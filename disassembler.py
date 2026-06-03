#!/usr/bin/env python3
"""
反汇编脚本 —— 根据映射表将二进制字节码反汇编为可读的汇编指令。

用法:
    python disassembler.py <映射表.md> <code.bin> [-o output.md] [-e big|little]

    反汇编结果默认写入 "code_disassembled.md"（与输入文件同目录），同时打印到控制台。
    输出为 Markdown 表格格式，可在任何 Markdown 阅读器中渲染。

普适性改进:
    - 自动检测映射表列位置（不依赖固定列序）
    - 支持多操作数指令（如 <src:u8> <dst:u32>）
    - 支持 u8/u16/u32/u64、s8/s16/s32/s64、f32/f64 等类型
    - 支持多字节操作码（如 0F 05）
    - 支持大端/小端切换（-e 参数）
    - 健壮的表头识别（中英文均兼容）
    - 编码列噪声容错（自动忽略描述性文本）
"""

import re
import sys
import struct
from dataclasses import dataclass
from pathlib import Path


# ---------------------------------------------------------------------------
# 数据类型
# ---------------------------------------------------------------------------

@dataclass
class Operand:
    """单条指令的一个操作数描述。"""
    label: str          # 操作数名称，如 "target", "imm"
    size: int           # 字节数: 1, 2, 4, 8
    type_char: str      # 'u'=无符号整数, 's'=有符号整数, 'f'=浮点


# 全局端序设置
ENDIAN = 'little'       # 'little' | 'big'
STRUCT_PREFIX = '<'     # struct 模块前缀


# ---------------------------------------------------------------------------
# 1. 解析映射表
# ---------------------------------------------------------------------------

# 匹配编码列中的操作数描述: <label:type>
# 例如: <target:u32>, <imm:s8>, <src:u16>, <value:f64>
_OPERAND_RE = re.compile(r'<(\w+):([sifu])(8|16|32|64)>')

_TYPE_LETTERS = {
    'u': 'u',  # unsigned
    's': 's',  # signed
    'i': 's',  # integer → signed
    'f': 'f',  # float
}

# 用于识别表头行的关键词
_HEADER_OPCODE_KEYS = {'opcode', '操作码', 'op', 'code', '编码值', '字节码'}
_HEADER_MNEMONIC_KEYS = {'助记符', 'mnemonic', '指令', 'instruction', 'insn', '名称', 'name'}
_HEADER_ENCODING_KEYS = {'编码', 'encoding', 'enc', '格式', 'format', 'operand'}


def _is_header_or_sep(cell: str) -> bool:
    """判断单元格是否为表头或分隔行。"""
    cell = cell.strip().lower()
    if not cell:
        return True
    if cell.startswith('---') or cell.startswith('==='):
        return True
    if set(cell) <= {'-', '=', ':', ' '}:
        return True
    # 表头关键词
    if cell in _HEADER_OPCODE_KEYS | _HEADER_MNEMONIC_KEYS | _HEADER_ENCODING_KEYS:
        return True
    if cell in {'操作', '说明', '描述', 'description', 'comment', '备注', 'notes'}:
        return True
    return False


def _parse_single_opcode(raw: str) -> bytes:
    """
    将单个操作码字符串解析为字节序列。
      "0x00"    → b'\x00'
      "0F 05"   → b'\x0f\x05'
      "0F05"    → b'\x0f\x05'  (按 2 位一组拆分)
    """
    raw = raw.strip()
    # 去掉 0x / 0X 前缀
    cleaned = re.sub(r'\b0[xX]', '', raw).strip()
    # 按空白分割
    parts = cleaned.split()
    if not parts:
        return b''
    if len(parts) == 1:
        hex_str = parts[0]
        # "0F05" 长度 > 2 且为偶数 → 按每 2 字符拆分
        if len(hex_str) > 2 and len(hex_str) % 2 == 0 and ' ' not in raw:
            parts = [hex_str[i:i+2] for i in range(0, len(hex_str), 2)]
    return bytes(int(p, 16) for p in parts if p)


def parse_opcode_bytes(raw: str) -> list[bytes]:
    """
    解析 Opcode 列，支持单值、范围和显式多字节。
      "0x00"        → [b'\x00']
      "0x15-0x16"   → [b'\x15', b'\x16']
      "0F 05"       → [b'\x0f\x05']
      "0x0F05"      → [b'\x0f\x05']
    """
    raw = raw.strip()
    # 范围: 0x15-0x16 或 0F 05 - 0F 07
    m = re.match(r'(.+?)\s*[-–—]\s*(.+)$', raw)
    if m:
        lo_bytes = _parse_single_opcode(m.group(1))
        hi_bytes = _parse_single_opcode(m.group(2))
        if len(lo_bytes) == len(hi_bytes) and lo_bytes[:-1] == hi_bytes[:-1]:
            # 最后字节递变
            prefix = lo_bytes[:-1]
            result = []
            for b in range(lo_bytes[-1], hi_bytes[-1] + 1):
                result.append(prefix + bytes([b]))
            return result
        # 无法递变，返回两端点
        return [lo_bytes, hi_bytes]
    else:
        return [_parse_single_opcode(raw)]


def parse_operands(enc: str) -> list[Operand]:
    """
    从编码列字符串中提取所有操作数。
      "`00 <target:u32>`"    → [Operand('target', 4, 'u')]
      "`03 <imm:u8>`"        → [Operand('imm', 1, 'u')]
      "`05`"                 → []
      "`15` 或 `16`"         → []
      "`<seg:u16> <off:u32>`" → [Operand('seg', 2, 'u'), Operand('off', 4, 'u')]
    """
    operands = []
    for m in _OPERAND_RE.finditer(enc):
        label = m.group(1)
        type_letter = _TYPE_LETTERS.get(m.group(2), m.group(2))
        bits = int(m.group(3))
        operands.append(Operand(
            label=label,
            size=bits // 8,
            type_char=type_letter,
        ))
    return operands


def _detect_column_indices(header_cols: list[str]) -> tuple[int, int, int]:
    """
    从表头行自动检测各列索引。
    返回 (opcode_idx, mnemonic_idx, encoding_idx)
    """
    opcode_idx = mnemonic_idx = encoding_idx = -1

    for i, col in enumerate(header_cols):
        c = col.strip().lower()
        if c in _HEADER_OPCODE_KEYS:
            opcode_idx = i
        elif c in _HEADER_MNEMONIC_KEYS:
            mnemonic_idx = i
        elif c in _HEADER_ENCODING_KEYS:
            encoding_idx = i

    # 未检测到的列使用默认位置（兼容无表头的情况）
    if opcode_idx == -1:
        opcode_idx = 1
    if mnemonic_idx == -1:
        mnemonic_idx = 2
    if encoding_idx == -1:
        encoding_idx = 4

    return opcode_idx, mnemonic_idx, encoding_idx


def load_mapping_table(path: str) -> dict:
    """
    读取映射表，返回 opcode_map。
      opcode_map: { bytes: (mnemonic: str, operands: list[Operand]), ... }
    """
    opcode_map: dict[bytes, tuple[str, list[Operand]]] = {}

    with open(path, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    # 先找出表头行以确定列位置
    col_opcode = 1
    col_mnemonic = 2
    col_encoding = 4
    header_found = False

    for line in lines:
        line = line.strip()
        if not line or not line.startswith('|'):
            continue

        cols = [c.strip() for c in line.split('|')]
        if len(cols) < 3:
            continue

        # 检测表头
        if not header_found:
            is_header_row = all(
                _is_header_or_sep(cols[i]) if i < len(cols) else True
                for i in [1, 2, 3] if i < len(cols)
            )
            if is_header_row:
                col_opcode, col_mnemonic, col_encoding = _detect_column_indices(cols)
                header_found = True
                continue

        # 检测分隔行 (|---|---|...|)
        if all(c.strip().startswith('---') or c.strip() == '' for c in cols if c.strip()):
            continue

        # 提取数据
        max_idx = max(col_opcode, col_mnemonic, col_encoding)
        if len(cols) <= max_idx:
            continue

        opcode_str = cols[col_opcode]
        mnemonic   = cols[col_mnemonic]
        encoding   = cols[col_encoding]

        # 再次跳过表头/分隔（万一第一行没被识别）
        if _is_header_or_sep(opcode_str) or _is_header_or_sep(mnemonic):
            continue

        # 解析
        try:
            opcode_seq_list = parse_opcode_bytes(opcode_str)
        except (ValueError, IndexError):
            continue

        operands = parse_operands(encoding)

        for opcode_seq in opcode_seq_list:
            opcode_map[opcode_seq] = (mnemonic, operands)

    return opcode_map


# ---------------------------------------------------------------------------
# 2. 反汇编
# ---------------------------------------------------------------------------

def format_operand_value(data: bytes, operand: Operand) -> str:
    """将操作数字节按类型格式化为可读字符串。"""
    size = operand.size
    if size == 0:
        return ""

    if operand.type_char == 'f':
        # 浮点
        if size == 4:
            val = struct.unpack(STRUCT_PREFIX + 'f', data)[0]
            return f"{val:.6f}"
        elif size == 8:
            val = struct.unpack(STRUCT_PREFIX + 'd', data)[0]
            return f"{val:.6f}"

    # 整数: 始终按无符号解析为十六进制显示；有符号类型附加十进制
    if size == 1:
        uval = data[0]
        hex_str = f"0x{uval:02X}"
        if operand.type_char == 's':
            sval = struct.unpack(STRUCT_PREFIX + 'b', data)[0]
            if sval < 0:
                return f"{hex_str} ({sval:+d})"
        return hex_str
    elif size == 2:
        fmt_u = 'H'
        fmt_s = 'h'
    elif size == 4:
        fmt_u = 'I'
        fmt_s = 'i'
    elif size == 8:
        fmt_u = 'Q'
        fmt_s = 'q'
    else:
        return "?"

    uval = struct.unpack(STRUCT_PREFIX + fmt_u, data)[0]
    width = size * 2
    hex_str = f"0x{uval:0{width}X}"

    if operand.type_char == 's':
        sval = struct.unpack(STRUCT_PREFIX + fmt_s, data)[0]
        if sval < 0:
            return f"{hex_str} ({sval:+d})"

    return hex_str


def bytes_to_ascii(data: bytes) -> str:
    """将字节序列转为可打印 ASCII 表示，不可打印字符显示为 '.'"""
    result = []
    for b in data:
        if 0x20 <= b <= 0x7E:
            result.append(chr(b))
        else:
            result.append('.')
    return ''.join(result)


def disassemble(code: bytes, opcode_map: dict) -> list[dict]:
    """
    将字节码反汇编为结构化数据列表。
    支持变长操作码：每次尝试从最长到最短匹配已知操作码。

    返回: [{'addr': str, 'raw': str, 'instruction': str, 'ascii': str}, ...]
    """
    if not opcode_map:
        return []

    max_opcode_len = max(len(k) for k in opcode_map)
    records: list[dict] = []
    offset = 0
    n = len(code)

    while offset < n:
        start_offset = offset
        addr = f"{start_offset:04X}"

        # 尝试匹配操作码（从长到短）
        matched_opcode = None
        for length in range(min(max_opcode_len, n - offset), 0, -1):
            candidate = code[offset:offset + length]
            if candidate in opcode_map:
                matched_opcode = candidate
                break

        if matched_opcode is None:
            # 未知操作码 —— 跳过 1 字节
            raw = bytes([code[offset]])
            records.append({
                'addr': addr,
                'raw': raw.hex(' ').upper(),
                'instruction': f'??? (unknown opcode: 0x{code[offset]:02X})',
                'ascii': bytes_to_ascii(raw),
            })
            offset += 1
            continue

        mnemonic, operands = opcode_map[matched_opcode]
        offset += len(matched_opcode)

        # 计算总操作数字节数
        total_operand_size = sum(op.size for op in operands)

        # 检查截断
        if offset + total_operand_size > n:
            raw = matched_opcode
            records.append({
                'addr': addr,
                'raw': raw.hex(' ').upper(),
                'instruction': f'{mnemonic} [truncated]',
                'ascii': bytes_to_ascii(raw),
            })
            break

        # 读取并格式化各操作数
        operand_strs = []
        pos = offset
        for op in operands:
            if pos + op.size > n:
                operand_strs.append('?')
                break
            op_data = code[pos:pos + op.size]
            val_str = format_operand_value(op_data, op)
            operand_strs.append(val_str)
            pos += op.size

        offset = pos

        # 组装指令字符串
        if operand_strs:
            instruction = f"{mnemonic} {', '.join(operand_strs)}"
        else:
            instruction = mnemonic

        raw_bytes = code[start_offset:offset]
        records.append({
            'addr': addr,
            'raw': raw_bytes.hex(' ').upper(),
            'instruction': instruction,
            'ascii': bytes_to_ascii(raw_bytes),
        })

    return records


# ---------------------------------------------------------------------------
# 3. 输出格式化
# ---------------------------------------------------------------------------

def format_markdown(records: list[dict]) -> str:
    """将反汇编记录格式化为 Markdown 表格。"""
    lines = []
    lines.append("| ADDR | RAW | INSTRUCTION | ASCII |")
    lines.append("|------|-----|-------------|-------|")
    for r in records:
        lines.append(
            f"| `{r['addr']}` | `{r['raw']}` | {r['instruction']} | `{r['ascii']}` |"
        )
    return '\n'.join(lines)


def format_plain(records: list[dict]) -> str:
    """将反汇编记录格式化为等宽纯文本（控制台用）。"""
    lines = []
    lines.append("ADDR  RAW                         INSTRUCTION                    | ASCII")
    lines.append("-" * 80)
    for r in records:
        raw_padded = r['raw'].ljust(25)
        ins_padded = r['instruction'].ljust(38)
        lines.append(f"{r['addr']}: {raw_padded} {ins_padded} | {r['ascii']}")
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# 4. 主入口
# ---------------------------------------------------------------------------

def main():
    global ENDIAN, STRUCT_PREFIX

    # 解析命令行参数
    args = sys.argv[1:]
    mapping_path = None
    code_path = None
    output_path = None

    i = 0
    while i < len(args):
        if args[i] == '-o' and i + 1 < len(args):
            output_path = args[i + 1]
            i += 2
        elif args[i] == '-e' and i + 1 < len(args):
            endian_arg = args[i + 1].lower()
            if endian_arg in ('big', 'be', '>'):
                ENDIAN = 'big'
                STRUCT_PREFIX = '>'
            elif endian_arg in ('little', 'le', '<'):
                ENDIAN = 'little'
                STRUCT_PREFIX = '<'
            else:
                print(f"错误: 未知端序 '{args[i+1]}'，应为 big 或 little")
                sys.exit(1)
            i += 2
        elif mapping_path is None:
            mapping_path = args[i]
            i += 1
        elif code_path is None:
            code_path = args[i]
            i += 1
        else:
            i += 1

    if mapping_path is None or code_path is None:
        print("用法: python disassembler.py <映射表.md> <code.bin> [-o output.md] [-e big|little]")
        print()
        print("  映射表.md   - Markdown 表格，至少含 Opcode/助记符/编码 三列")
        print("  code.bin    - 待反汇编的二进制字节码文件")
        print("  -o output   - 可选，指定输出文件路径（默认: code_disassembled.md）")
        print("  -e endian   - 可选，端序: little(默认) | big")
        print()
        print("  脚本自动检测列位置，支持多操作数、变长操作码、有符号/浮点类型。")
        sys.exit(1)

    # 默认输出路径
    if output_path is None:
        code_file = Path(code_path)
        output_path = str(code_file.with_suffix('')) + '_disassembled.md'

    # 读取映射表
    try:
        opcode_map = load_mapping_table(mapping_path)
    except FileNotFoundError:
        print(f"错误: 找不到映射表文件 '{mapping_path}'")
        sys.exit(1)
    except Exception as e:
        print(f"错误: 解析映射表失败 - {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

    max_opcode_len = max((len(k) for k in opcode_map), default=1)
    print(f"[*] 已加载 {len(opcode_map)} 条操作码映射（最长操作码: {max_opcode_len} 字节）")
    print(f"[*] 端序: {ENDIAN}")

    # 读取字节码
    try:
        with open(code_path, 'rb') as f:
            code = f.read()
    except FileNotFoundError:
        print(f"错误: 找不到字节码文件 '{code_path}'")
        sys.exit(1)

    print(f"[*] 已读取 {len(code)} 字节字节码")

    # 反汇编
    records = disassemble(code, opcode_map)
    print(f"[*] 反汇编完成，共 {len(records)} 条指令\n")

    # 写入 Markdown 文件
    md_content = format_markdown(records)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(md_content + '\n')
    print(f"[+] Markdown 结果已写入 '{output_path}'")

    # 控制台打印纯文本版本
    print()
    print(format_plain(records))


if __name__ == '__main__':
    main()