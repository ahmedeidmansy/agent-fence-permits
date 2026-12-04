"""A tiny YAML-subset reader so agent-fence-permits has zero dependencies.

Supported: nested maps, lists ("- item", "- key: value" maps), inline lists
[a, b], quoted and plain scalars, true/false/null/ints, and # comments.
Not supported: anchors, multi-line strings, flow maps, tags. Policy files that
need more can be written as JSON instead (.json is accepted too).
"""
import re


class YamlError(ValueError):
    pass


def _strip_comment(line):
    out, q = [], None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _split_inline(s):
    parts, cur, q, depth = [], [], None, 0
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur.append(ch)
        elif ch == "[":
            depth += 1
            cur.append(ch)
        elif ch == "]":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur)
    if tail.strip():
        parts.append(tail)
    return parts


def _scalar(s):
    s = s.strip()
    if s == "":
        return None
    if s[0] == "[":
        if s[-1] != "]":
            raise YamlError("unterminated inline list: " + s)
        return [_scalar(p) for p in _split_inline(s[1:-1])]
    if s[0] in "\"'":
        if len(s) < 2 or s[-1] != s[0]:
            raise YamlError("unterminated string: " + s)
        body = s[1:-1]
        if s[0] == '"':
            body = body.replace('\\"', '"').replace("\\\\", "\\")
        else:
            body = body.replace("''", "'")
        return body
    low = s.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return s


_KEY = re.compile(r"""^("[^"]*"|'[^']*'|[^\s"'\[{\-#][^:]*|-[^\s:][^:]*):(?:\s+(.*)|$)""")


class _Parser:
    def __init__(self, text):
        self.lines = []
        for n, raw in enumerate(text.splitlines(), 1):
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raise YamlError("line %d: tabs are not allowed for indentation" % n)
            s = _strip_comment(raw)
            if s.strip() in ("", "---"):
                continue
            self.lines.append([len(s) - len(s.lstrip(" ")), s.strip(), n])
        self.i = 0

    def parse(self):
        if not self.lines:
            return {}
        v = self.block(self.lines[0][0])
        if self.i != len(self.lines):
            raise YamlError("line %d: unexpected indentation" % self.lines[self.i][2])
        return v

    def block(self, indent):
        if self.lines[self.i][1].startswith("- ") or self.lines[self.i][1] == "-":
            return self.seq(indent)
        return self.mapping(indent)

    def seq(self, indent):
        out = []
        while self.i < len(self.lines):
            ind, text, n = self.lines[self.i]
            if ind != indent or not (text.startswith("- ") or text == "-"):
                break
            rest = text[1:].strip()
            if rest == "":
                self.i += 1
                if self.i < len(self.lines) and self.lines[self.i][0] > indent:
                    out.append(self.block(self.lines[self.i][0]))
                else:
                    out.append(None)
            elif _KEY.match(rest):
                self.lines[self.i] = [indent + 2, rest, n]
                out.append(self.mapping(indent + 2))
            else:
                self.i += 1
                out.append(_scalar(rest))
        return out

    def mapping(self, indent):
        out = {}
        while self.i < len(self.lines):
            ind, text, n = self.lines[self.i]
            if ind < indent:
                break
            if ind > indent:
                raise YamlError("line %d: unexpected indentation" % n)
            if text.startswith("- "):
                break
            m = _KEY.match(text)
            if not m:
                raise YamlError("line %d: cannot read %r" % (n, text))
            key = _scalar(m.group(1)) if m.group(1)[0] in "\"'" else m.group(1).strip()
            val = m.group(2)
            self.i += 1
            if val is None or val.strip() == "":
                if self.i < len(self.lines) and (
                    self.lines[self.i][0] > indent
                    or (self.lines[self.i][0] == indent and self.lines[self.i][1].startswith("- "))
                ):
                    out[key] = self.block(self.lines[self.i][0])
                else:
                    out[key] = None
            else:
                out[key] = _scalar(val)
        return out


def loads(text):
    return _Parser(text).parse()
