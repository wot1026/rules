#!/usr/bin/env python3
"""
统一规则写法（在 Fork.yml 排序/去重和分发到各客户端之前执行）

处理内容：
  1. 裸域名补类型前缀（SukkaW domainset、AWAvenue 等源一行一个域名）：
       .example.com / +.example.com -> DOMAIN-SUFFIX,example.com
       example.com                  -> DOMAIN,example.com
       含 * 的写法                   -> DOMAIN-WILDCARD,...
  2. HOST / HOST-SUFFIX / HOST-KEYWORD（大小写不限）改为 DOMAIN 系写法
  3. 去掉规则行末尾自带的策略（如 ", reject"），保留 no-resolve
  4. 去掉上游成品文件自带的 "# 规则名称" / "# 规则统计" 头，避免重复

用法：python3 normalize_rules.py <目录>（处理目录下所有 .list）
"""

import glob
import os
import re
import sys

RENAME = {
    "HOST": "DOMAIN",
    "HOST-SUFFIX": "DOMAIN-SUFFIX",
    "HOST-KEYWORD": "DOMAIN-KEYWORD",
    "HOST-WILDCARD": "DOMAIN-WILDCARD",
}
POLICIES = {"reject", "direct", "proxy"}
BARE = re.compile(r"^(\+\.|\.)?([A-Za-z0-9_*?-]+(?:\.[A-Za-z0-9_*?-]+)*)\.?$")
TYPED = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)\s*,\s*(.*)$")
LOGICAL = {"AND", "OR", "NOT", "URL-REGEX", "USER-AGENT"}  # 值里可能含逗号，原样保留


def normalize(line):
    line = line.strip().lstrip("﻿")
    if line.startswith(("# 规则名称:", "# 规则统计:")):
        return None
    if not line or line.startswith(("#", ";", "//")):
        return line

    m = TYPED.match(line)
    if m:
        kind = m.group(1).upper()
        kind = RENAME.get(kind, kind)
        rest = m.group(2)
        if kind not in LOGICAL:
            parts = [p.strip() for p in rest.split(",")]
            if len(parts) > 1 and parts[-1].lower() in POLICIES:
                parts.pop()
            rest = ",".join(parts)
        return f"{kind},{rest}"

    m = BARE.match(line)
    if m:
        prefix, domain = m.groups()
        # 纯 IP 段等不含字母的写法留给后续步骤处理
        if re.search(r"[A-Za-z*]", domain) and (prefix or "." in domain):
            if "*" in domain or "?" in domain:
                return f"DOMAIN-WILDCARD,{'*.' if prefix else ''}{domain}"
            return f"{'DOMAIN-SUFFIX' if prefix else 'DOMAIN'},{domain}"
    return line


def main():
    if len(sys.argv) != 2:
        sys.exit("用法: python3 normalize_rules.py <目录>")
    files = glob.glob(os.path.join(sys.argv[1], "*.list"))
    if not files:
        sys.exit(f"{sys.argv[1]} 下没有 .list 文件")
    for path in files:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            out = [n for n in (normalize(l) for l in f) if n is not None]
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
    print(f"✅ 已整理 {len(files)} 个规则文件")


if __name__ == "__main__":
    main()
