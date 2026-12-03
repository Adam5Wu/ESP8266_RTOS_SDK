#!/usr/bin/env python
#
# Copyright 2018 Espressif Systems (Shanghai) PTE LTD
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Modified 2026 Adam5Wu (ESP8266_RTOS_SDK GCC 16 / OSS port)

import argparse
import importlib.metadata
import os
import platform
import re
import sys

_PEP440_RE = re.compile(
    r"^\s*v?"
    r"(?:(?P<epoch>[0-9]+)!)?"
    r"(?P<release>[0-9]+(?:\.[0-9]+)*)"
    r"(?P<pre>[-_.]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?"
    r"(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?"
    r"(?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?"
    r"\s*$",
    re.IGNORECASE,
)

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*(.*)$"
)

_SPEC_RE = re.compile(r"^\s*(===|~=|[<>!=]=|[<>])\s*(.+?)\s*$")

_MARKER_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<op>===|~=|<=|>=|!=|==|<|>)
        |(?P<lparen>\()
        |(?P<rparen>\))
        |(?P<str>'[^']*'|"[^"]*")
        |(?P<ident>[A-Za-z_][A-Za-z0-9_.]*)
    )""",
    re.VERBOSE,
)

_PRE_MAP = {
    "a": "a",
    "alpha": "a",
    "b": "b",
    "beta": "b",
    "c": "rc",
    "rc": "rc",
    "pre": "rc",
    "preview": "rc",
}

_VERSION_MARKER_VARS = frozenset(
    ("python_version", "python_full_version", "implementation_version")
)


def _normalize_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _get_installed_version(pkg_name):
    norm = _normalize_name(pkg_name)
    for candidate in (pkg_name, norm):
        try:
            ver = importlib.metadata.version(candidate)
            if ver is not None:
                return ver
        except importlib.metadata.PackageNotFoundError:
            pass
    for dist in importlib.metadata.distributions():
        dist_name = dist.metadata.get("Name") or ""
        if _normalize_name(dist_name) == norm and dist.version is not None:
            return dist.version
    raise importlib.metadata.PackageNotFoundError(pkg_name)


def _parse_version(ver_str):
    m = _PEP440_RE.match(ver_str)
    if not m:
        raise ValueError("Invalid PEP 440 version: {!r}".format(ver_str))
    epoch = int(m.group("epoch")) if m.group("epoch") else 0
    release_raw = tuple(int(p) for p in m.group("release").split("."))
    rel_norm = list(release_raw)
    while len(rel_norm) > 1 and rel_norm[-1] == 0:
        rel_norm.pop()
    release_norm = tuple(rel_norm)

    pre = None
    if m.group("pre") is not None:
        pre_l = _PRE_MAP[m.group("pre_l").lower()]
        pre_n = int(m.group("pre_n")) if m.group("pre_n") else 0
        pre = (pre_l, pre_n)

    post = None
    if m.group("post") is not None:
        if m.group("post_n1") is not None:
            post = int(m.group("post_n1"))
        elif m.group("post_n2") is not None:
            post = int(m.group("post_n2"))
        else:
            post = 0

    dev = None
    if m.group("dev") is not None:
        dev = int(m.group("dev_n")) if m.group("dev_n") else 0

    local = None
    if m.group("local") is not None:
        local = tuple(
            (0, int(seg)) if seg.isdigit() else (1, seg.lower())
            for seg in re.split(r"[-_.]", m.group("local"))
        )

    if pre is None and post is None and dev is not None:
        pre_key = (-2,)
    elif pre is None:
        pre_key = (1,)
    else:
        pre_key = (0, pre[0], pre[1])
    post_key = (-1,) if post is None else (0, post)
    dev_key = (1,) if dev is None else (0, dev)
    local_key = (-1,) if local is None else (0, local)

    cmp_key_nolocal = (epoch, release_norm, pre_key, post_key, dev_key)
    cmp_key = cmp_key_nolocal + (local_key,)
    return {
        "epoch": epoch,
        "release_raw": release_raw,
        "release_norm": release_norm,
        "pre": pre,
        "post": post,
        "dev": dev,
        "local": local,
        "cmp_key_nolocal": cmp_key_nolocal,
        "cmp_key": cmp_key,
    }


def _wildcard_match(inst_str, prefix_str):
    if not prefix_str.endswith(".*"):
        raise ValueError("Not a wildcard spec: {!r}".format(prefix_str))
    inst = _parse_version(inst_str)
    spec = _parse_version(prefix_str[:-2])
    if spec["pre"] is not None or spec["post"] is not None or spec["dev"] is not None or spec["local"] is not None:
        raise ValueError("Invalid PEP 440 wildcard specifier: {!r}".format(prefix_str))
    if inst["epoch"] != spec["epoch"]:
        return False
    prefix_len = len(spec["release_raw"])
    inst_padded = inst["release_raw"] + (0,) * max(0, prefix_len - len(inst["release_raw"]))
    return inst_padded[:prefix_len] == spec["release_raw"]


def _check_specifier(inst_str, op, spec_str):
    if op == "===":
        return inst_str.strip() == spec_str.strip()

    if spec_str.endswith(".*"):
        if op == "==":
            return _wildcard_match(inst_str, spec_str)
        if op == "!=":
            return not _wildcard_match(inst_str, spec_str)
        raise ValueError("Wildcard not permitted with operator {!r}".format(op))

    inst = _parse_version(inst_str)
    spec = _parse_version(spec_str)

    if op == "~=":
        if len(spec["release_raw"]) < 2:
            raise ValueError("~= requires at least 2 release segments: {!r}".format(spec_str))
        if inst["cmp_key_nolocal"] < spec["cmp_key_nolocal"]:
            return False
        prefix_len = len(spec["release_raw"]) - 1
        if inst["epoch"] != spec["epoch"]:
            return False
        inst_padded = inst["release_raw"] + (0,) * max(0, prefix_len - len(inst["release_raw"]))
        return inst_padded[:prefix_len] == spec["release_raw"][:prefix_len]

    if op in ("==", "!="):
        if spec["local"] is None:
            eq = inst["cmp_key_nolocal"] == spec["cmp_key_nolocal"]
        else:
            eq = inst["cmp_key"] == spec["cmp_key"]
        return eq if op == "==" else not eq

    ik = inst["cmp_key_nolocal"]
    sk = spec["cmp_key_nolocal"]
    if op == ">=":
        return ik >= sk
    if op == "<=":
        return ik <= sk
    if op == ">":
        return ik > sk
    if op == "<":
        return ik < sk
    raise ValueError("Unsupported specifier operator: {!r}".format(op))


def _format_implementation_version():
    info = sys.implementation.version
    ver = "{}.{}.{}".format(info.major, info.minor, info.micro)
    kind = info.releaselevel
    if kind != "final":
        kind_map = {"alpha": "a", "beta": "b", "candidate": "rc"}
        ver += "{}{}".format(kind_map.get(kind, kind[0]), info.serial)
    return ver


def _marker_environment():
    return {
        "os_name": os.name,
        "sys_platform": sys.platform,
        "platform_machine": platform.machine(),
        "platform_python_implementation": platform.python_implementation(),
        "platform_release": platform.release(),
        "platform_system": platform.system(),
        "platform_version": platform.version(),
        "python_version": "{}.{}".format(sys.version_info[0], sys.version_info[1]),
        "python_full_version": platform.python_version(),
        "implementation_name": sys.implementation.name,
        "implementation_version": _format_implementation_version(),
        "extra": "",
    }


def _tokenize_marker(marker_str):
    tokens = []
    pos = 0
    length = len(marker_str)
    while pos < length:
        if marker_str[pos].isspace():
            pos += 1
            continue
        m = _MARKER_TOKEN_RE.match(marker_str, pos)
        if not m:
            raise ValueError("Invalid marker syntax near {!r}".format(marker_str[pos:]))
        pos = m.end()
        if m.group("op") is not None:
            tokens.append(("OP", m.group("op")))
        elif m.group("lparen") is not None:
            tokens.append(("LPAREN", "("))
        elif m.group("rparen") is not None:
            tokens.append(("RPAREN", ")"))
        elif m.group("str") is not None:
            tokens.append(("STR", m.group("str")[1:-1]))
        elif m.group("ident") is not None:
            tokens.append(("IDENT", m.group("ident")))
    return tokens


def _eval_marker(marker_str):
    tokens = _tokenize_marker(marker_str)
    if not tokens:
        raise ValueError("Empty environment marker")
    env = _marker_environment()
    idx = [0]

    def peek():
        return tokens[idx[0]] if idx[0] < len(tokens) else None

    def consume():
        tok = tokens[idx[0]]
        idx[0] += 1
        return tok

    def parse_value():
        tok = peek()
        if tok is None:
            raise ValueError("Unexpected end of marker")
        if tok[0] == "STR":
            consume()
            return tok[1], None
        if tok[0] == "IDENT":
            key = tok[1].replace(".", "_")
            if key in env:
                consume()
                return env[key], key
        raise ValueError("Unexpected marker token: {!r}".format(tok))

    def parse_op():
        tok = peek()
        if tok is None:
            raise ValueError("Expected marker operator")
        if tok[0] == "OP":
            consume()
            return tok[1]
        if tok == ("IDENT", "in"):
            consume()
            return "in"
        if tok == ("IDENT", "not"):
            consume()
            nxt = peek()
            if nxt != ("IDENT", "in"):
                raise ValueError("Expected 'in' after 'not' in marker")
            consume()
            return "not in"
        raise ValueError("Expected marker operator, got {!r}".format(tok))

    def eval_cmp(lhs, lhs_var, op, rhs, rhs_var):
        if op == "in":
            return lhs in rhs
        if op == "not in":
            return lhs not in rhs
        if lhs_var in _VERSION_MARKER_VARS:
            return _check_specifier(lhs, op, rhs)
        if rhs_var in _VERSION_MARKER_VARS:
            flip = {"==": "==", "!=": "!=", "===": "===", "<": ">", "<=": ">=", ">": "<", ">=": "<="}
            if op in flip:
                return _check_specifier(rhs, flip[op], lhs)
            return _check_specifier(rhs, op, lhs)
        if op in ("==", "==="):
            return lhs == rhs
        if op == "!=":
            return lhs != rhs
        if op == "<":
            return lhs < rhs
        if op == "<=":
            return lhs <= rhs
        if op == ">":
            return lhs > rhs
        if op == ">=":
            return lhs >= rhs
        raise ValueError("Unsupported marker operator: {!r}".format(op))

    def parse_atom():
        tok = peek()
        if tok is not None and tok[0] == "LPAREN":
            consume()
            val = parse_or()
            close_tok = peek()
            if close_tok is None or close_tok[0] != "RPAREN":
                raise ValueError("Unclosed '(' in marker")
            consume()
            return val
        lhs, lhs_var = parse_value()
        op = parse_op()
        rhs, rhs_var = parse_value()
        return eval_cmp(lhs, lhs_var, op, rhs, rhs_var)

    def parse_and():
        val = parse_atom()
        while peek() == ("IDENT", "and"):
            consume()
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_or():
        val = parse_and()
        while peek() == ("IDENT", "or"):
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    result = parse_or()
    if idx[0] != len(tokens):
        raise ValueError("Unexpected trailing token in marker: {!r}".format(tokens[idx[0]]))
    return result


def _split_marker(req_line):
    in_quote = None
    for i, ch in enumerate(req_line):
        if ch in ("'", '"'):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == ";" and in_quote is None:
            return req_line[:i].strip(), req_line[i + 1:].strip()
    return req_line.strip(), None


def _check_requirement(raw_line):
    req_line = re.sub(r"(?:^|\s)#.*$", "", raw_line).strip()
    if not req_line:
        return True

    req_part, marker = _split_marker(req_line)
    try:
        if marker is not None and not _eval_marker(marker):
            return True
        m = _REQ_LINE_RE.match(req_part)
        if not m:
            return False
        pkg_name = m.group(1)
        spec_part = m.group(3).strip()
        if spec_part.startswith("(") and spec_part.endswith(")"):
            spec_part = spec_part[1:-1].strip()

        inst_ver = _get_installed_version(pkg_name)
        if spec_part:
            for item in spec_part.split(","):
                item = item.strip()
                if not item:
                    continue
                sm = _SPEC_RE.match(item)
                if not sm:
                    return False
                if not _check_specifier(inst_ver, sm.group(1), sm.group(2)):
                    return False
        return True
    except (importlib.metadata.PackageNotFoundError, ValueError):
        return False


def escape_backslash(path):
    if sys.platform == "win32":
        # escaped backslashes are necessary in order to be able to copy-paste the printed path
        return path.replace("\\", "\\\\")
    else:
        return path


def is_virtualenv():
    """Detects if current python is inside virtualenv, pyvenv (python 3.4-3.5) or venv"""

    return (hasattr(sys, 'real_prefix') or
            (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix))


if __name__ == "__main__":
    idf_path = os.getenv("IDF_PATH") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    parser = argparse.ArgumentParser(description='ESP8266 Python package dependency checker')
    parser.add_argument('--requirements', '-r',
                        help='Path to the requirements file',
                        default=os.path.join(idf_path, 'requirements.txt'))
    args = parser.parse_args()

    not_satisfied = []
    with open(args.requirements, encoding="utf-8") as f:
        for line in f:
            req_line = re.sub(r"(?:^|\s)#.*$", "", line).strip()
            if not req_line:
                continue
            if not _check_requirement(req_line):
                not_satisfied.append(req_line)

    if len(not_satisfied) > 0:
        print('The following Python requirements are not satisfied:')
        for requirement in not_satisfied:
            print(requirement)
        print('Please refer to the Get Started section of the ESP-IDF Programming Guide for setting up the required'
              ' packages.')
        print('Alternatively, you can run "{} -m pip install {}-r {}" for resolving the issue.'
              ''.format(escape_backslash(sys.executable),
                        '' if is_virtualenv() else '--user ',
                        escape_backslash(args.requirements)))
        sys.exit(1)

    print('Python requirements from {} are satisfied.'.format(args.requirements))
