"""Class-method & instance-binding index for cross-file `instanceVar.method()`
resolution.

The symbol table indexes a class as a single symbol but not its methods, and
not instance bindings like `export const redisClient = new RedisClient()`. So
`--trace setCrawlSession` / `--impact setCrawlSession` found 0 references when
the method is only ever called as `redisClient.setCrawlSession(...)` — a very
common pattern (singletons, service objects).

This module adds, in one AST walk per file:
  • method_owners   : method name      -> set of classes that define it
  • method_defs     : method name      -> [(class, file, line)] definition sites
  • singletons      : (file, exportName)-> class   (`export const x = new C()`)
  • local_instances : file             -> {var -> class}  (any `const x = new C()`)
  • member_calls    : method name      -> [MemberCall(file, line, receiver, code)]

Resolution is confidence-tiered so an ambiguous receiver never produces a
silent false positive:
  • confirmed  — receiver resolves to a class that DEFINES the method
  • likely     — exactly one class in the codebase defines the method, receiver
                 type unknown
  • unverified — 2+ classes define the method, receiver type unknown

A receiver that resolves to a class which does NOT define the method is
excluded entirely (it's a same-named method on an unrelated class).
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set, Optional, Tuple


@dataclass
class MemberCall:
    file: str
    line: int
    receiver: str       # the variable before the dot
    code: str           # the source line, trimmed


@dataclass
class MethodIndex:
    method_owners: Dict[str, Set[str]] = field(default_factory=dict)
    method_defs: Dict[str, List[Tuple[str, str, int]]] = field(default_factory=dict)
    singletons: Dict[Tuple[str, str], str] = field(default_factory=dict)
    local_instances: Dict[str, Dict[str, str]] = field(default_factory=dict)
    member_calls: Dict[str, List[MemberCall]] = field(default_factory=dict)

    def is_method(self, name: str) -> bool:
        return name in self.method_owners


# ─── Per-file extraction (called inside _parse_and_extract) ──────────────────

def _node_text(node, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode('utf8', errors='ignore')


def _field(node, name):
    try:
        return node.child_by_field_name(name)
    except Exception:
        return None


def _class_name(class_node, source: bytes) -> Optional[str]:
    n = _field(class_node, 'name')
    if n is not None:
        return _node_text(n, source)
    for c in class_node.children:
        if c.type in ('type_identifier', 'identifier'):
            return _node_text(c, source)
    return None


def _new_expression_class(value_node, source: bytes) -> Optional[str]:
    """For a `new X()` / `new X` value node, return the constructor name X."""
    if value_node is None or value_node.type != 'new_expression':
        return None
    ctor = _field(value_node, 'constructor')
    if ctor is None:
        for c in value_node.children:
            if c.type in ('identifier', 'member_expression'):
                ctor = c
                break
    if ctor is None:
        return None
    # `new ns.Thing()` -> take the last segment
    text = _node_text(ctor, source)
    return text.split('.')[-1] if text else None


@dataclass
class FileMethodData:
    file: str
    methods: List[Tuple[str, str, int]] = field(default_factory=list)        # (method, class, line)
    instances: List[Tuple[str, str, bool]] = field(default_factory=list)      # (var, class, exported)
    calls: List[MemberCall] = field(default_factory=list)


def extract_method_data(root, source: bytes, file_path: str) -> FileMethodData:
    """One AST walk: collect class methods, `new X()` bindings, member calls."""
    data = FileMethodData(file=file_path)
    source_lines = source.decode('utf8', errors='ignore').split('\n')

    def code_at(line_1based: int) -> str:
        if 1 <= line_1based <= len(source_lines):
            return source_lines[line_1based - 1].strip()[:120]
        return ''

    def visit(node, exported: bool):
        t = node.type

        # `export ...` — propagate the exported flag to direct children
        if t in ('export_statement',):
            for c in node.children:
                visit(c, True)
            return

        # class C { method() {} }  — record each method -> class
        if t == 'class_declaration':
            cname = _class_name(node, source)
            if cname:
                body = _field(node, 'body')
                if body is not None:
                    for member in body.children:
                        if member.type == 'method_definition':
                            mname_node = _field(member, 'name')
                            if mname_node is None:
                                for c in member.children:
                                    if c.type == 'property_identifier':
                                        mname_node = c
                                        break
                            if mname_node is not None:
                                mname = _node_text(mname_node, source)
                                if mname and mname != 'constructor':
                                    data.methods.append(
                                        (mname, cname, member.start_point[0] + 1))
            # keep walking (nested classes / calls inside methods)
            for c in node.children:
                visit(c, False)
            return

        # const x = new C()   /   export const x = new C()
        if t in ('lexical_declaration', 'variable_declaration'):
            for decl in node.children:
                if decl.type != 'variable_declarator':
                    continue
                name_node = _field(decl, 'name')
                value_node = _field(decl, 'value')
                if name_node is not None and name_node.type == 'identifier':
                    cls = _new_expression_class(value_node, source)
                    if cls:
                        data.instances.append(
                            (_node_text(name_node, source), cls, exported))
            for c in node.children:
                visit(c, exported)
            return

        # receiver.method(...)  — record the member call site
        if t == 'call_expression' and node.children:
            callee = node.children[0]
            if callee.type == 'member_expression':
                obj = _field(callee, 'object')
                prop = _field(callee, 'property')
                if (obj is not None and obj.type == 'identifier'
                        and prop is not None and prop.type == 'property_identifier'):
                    receiver = _node_text(obj, source)
                    method = _node_text(prop, source)
                    line = node.start_point[0] + 1
                    data.calls.append(
                        MemberCall(file_path, line, receiver, code_at(line)))
                    # attach the method name as a key later in the merge step
                    data.calls[-1].method = method  # type: ignore[attr-defined]

        for c in node.children:
            visit(c, exported)

    visit(root, False)
    return data


# ─── Merge per-file data into a global MethodIndex ───────────────────────────

def build_method_index(per_file: List[FileMethodData]) -> MethodIndex:
    idx = MethodIndex()
    for fd in per_file:
        for (mname, cname, line) in fd.methods:
            idx.method_owners.setdefault(mname, set()).add(cname)
            idx.method_defs.setdefault(mname, []).append((cname, fd.file, line))
        for (var, cls, exported) in fd.instances:
            idx.local_instances.setdefault(fd.file, {})[var] = cls
            if exported:
                idx.singletons[(fd.file, var)] = cls
        for mc in fd.calls:
            method = getattr(mc, 'method', None)
            if method:
                idx.member_calls.setdefault(method, []).append(mc)
    return idx


# ─── Receiver -> class resolution (confidence tiers) ─────────────────────────

def resolve_receiver_class(receiver: str, in_file: str,
                           symbol_table, method_index: MethodIndex) -> Optional[str]:
    """Resolve a receiver variable to a class name, or None if unprovable.

    1. Local binding in the same file (`const x = new C()`).
    2. Imported singleton: follow the import of `receiver` to its source file
       and look up `export const receiver = new C()`.
    """
    local = method_index.local_instances.get(in_file, {})
    if receiver in local:
        return local[receiver]

    for imp in symbol_table.imports.get(in_file, []):
        if imp.local_name == receiver and imp.resolved_file:
            cls = method_index.singletons.get((imp.resolved_file, imp.original_name))
            if cls:
                return cls
    return None


def find_method_call_sites(method_name: str, in_file_filter: Optional[Set[str]],
                           symbol_table, method_index: MethodIndex) -> List[dict]:
    """Return resolved call sites of `method_name` with a confidence tier.

    in_file_filter: if given, only return call sites in these files (used by
    --impact to restrict to a specific class's method). None = all files.
    """
    owners = method_index.method_owners.get(method_name, set())
    if not owners:
        return []

    results = []
    for mc in method_index.member_calls.get(method_name, []):
        if in_file_filter is not None and mc.file not in in_file_filter:
            continue
        recv_class = resolve_receiver_class(mc.receiver, mc.file, symbol_table, method_index)
        if recv_class is not None:
            if recv_class in owners:
                confidence = 'confirmed'
            else:
                # receiver is a different class that also has this method name —
                # not a call to the class we're tracing; skip it
                continue
        elif len(owners) == 1:
            confidence = 'likely'
        else:
            confidence = 'unverified'
        results.append({
            'file': mc.file,
            'line': mc.line,
            'receiver': mc.receiver,
            'code': mc.code,
            'confidence': confidence,
            'resolved_class': recv_class,
        })
    results.sort(key=lambda r: (r['file'], r['line']))
    return results
