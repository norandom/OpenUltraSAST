"""Deterministic access-control verdicts from recognised entries and bounded paths."""

from __future__ import annotations

import re
import string
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from .. import mapping, source
from ..preprocess import FileTarget, count_loc, detect_language, detect_tags
from ..semantic.cfg import ControlContext, FunctionCfg
from ..semantic.cst import parse_function_nodes
from ..semantic.facts import load_facts
from ..semantic.ir import CallSite, FileIR, FunctionIR, trailing_name
from ..semantic.obligations.abstract_domain import (
    Completeness,
    EvidenceRelation,
    PairJudgment,
    PairJudgmentCounts,
    PathJudgment,
    count_pair_judgments,
    join_alternatives,
    parse_authority,
    parse_resource,
)
from ..semantic.obligations.cfg_dominance import CfgDominance
from ..semantic.obligations.check import _on_caller_hop, _relevant, _route_path, check_obligations
from ..semantic.obligations.enforcement import witnesses
from ..semantic.obligations.facts import load_obligation_facts
from ..semantic.obligations.judgment import aggregate_judgments, judgment_for_path
from ..semantic.obligations.operations import Discharge, Operation, find_discharges, find_operations, valid_witness
from ..semantic.obligations.paths import compose_paths
from ..semantic.obligations.policy import DEFAULT_POLICY_RELPATH, load_declared_policy
from ..semantic.obligations.resolution import CallBindings, CallTargetSet, SymbolId, bind_calls
from ..semantic.obligations.trace import AbstractTraceState, build_trace
from ..semantic.obligations.witness import match_witness
from .producers import Context, _safe_path


@dataclass(frozen=True)
class Coverage:
    files_by_language: dict[str, int]
    frameworks_recognised: dict[str, int]
    entry_points: int
    reached: int
    unreached: int
    operations_checked: int
    operations_discharged: int
    unchecked_by_reason: dict[str, int]
    # Requirement 7.1/7.6 (access-control-prover): three-way pair judgment totals, additive and zero
    # until the prover opts into abstract judgment (task 10.6). Indeterminate pairs are counted
    # neither clean nor discharged.
    pair_judgments: PairJudgmentCounts = PairJudgmentCounts()
    # Requirement 3.3/3.4 (access-control-prover): call-resolution outcome totals. Prover-mode
    # resolution has no bare-name fallback; every call lands in exactly one bucket.
    resolution_counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class ProverResult:
    findings: tuple[dict[str, Any], ...]
    coverage: Coverage
    degradations: tuple[dict[str, Any], ...]
    traces: tuple[dict[str, Any], ...] = ()
    # For a caller that asks about one location (dspy-driver task 4.4): the path and exact source span of each hop
    # of each trace, in the order of `traces`; and what the trace producer states for a location without a trace
    # (design.md Amendment 21): each file the prover could not read into IR, with the reason it counted
    # (`function` None), and each touched function with a call bound to no single target whose name names a
    # declaration holding an operation (`call_unresolved`, which no count holds), with the function's first and last
    # line as the IR has them (`start_line`, `end_line`): a caller identifies the function by its file and lines, not
    # by its name. Neither changes a verdict, a trace or a count.
    trace_nodes: tuple[tuple[tuple[str, int, int], ...], ...] = ()
    location_reasons: tuple[dict[str, Any], ...] = ()


def _note(reasons: Counter[str], location_reasons: list[dict[str, Any]], reason: str, path: str) -> None:
    """Count one reason the prover could not read a file, and keep the file it was counted for."""
    reasons[reason] += 1
    location_reasons.append({"path": path, "function": None, "reason": reason})


def _call_resolutions(key: tuple[str, str], function: FunctionIR, bindings: CallBindings) -> Iterator[tuple[CallSite, CallTargetSet]]:
    """Each call of the function with its own resolution: `bind_calls` keeps the calls of one line in order."""
    by_line: dict[int, list[CallSite]] = {}
    for call in function.calls:
        by_line.setdefault(call.line, []).append(call)
    for line, calls in by_line.items():
        yield from zip(calls, bindings.resolutions.get((key[0], key[1], line), ()), strict=False)


def _exact(target_set: CallTargetSet) -> bool:
    """A complete resolution to a single target: the only binding a path follows (Reqs 3.3/3.4)."""
    return not target_set.completeness.reasons and len(target_set.targets) == 1


# A language that reads two spellings as one function name, and the key it reads them by: PHP function and method
# names ignore ASCII case, Python reads identifiers in NFKC. Elsewhere a name is its source text, as the index keys it.
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_NAME_KEY: dict[str, Callable[[str], str]] = {
    "php": lambda text: text.translate(_ASCII_LOWER),
    "python": lambda text: unicodedata.normalize("NFKC", text),
}
# A call names declarations of its own file's language only; JavaScript and TypeScript are one.
_FAMILY = {"typescript": "javascript"}


def _called_name(call: CallSite, calls: Sequence[CallSite]) -> str | None:
    """The name a call is read by: what follows its last member access (`a.b`, `a?.b`), spelled as the symbol index
    keys a declaration (its source text). None when the IR named a call on a call's result (`f().g()`) after the inner
    call, one that starts on the same line, carries the same name and ends first: the name is then the inner call's,
    not the called one's. A name that is no identifier (a computed member, a JavaScript private name, a PHP variable)
    is kept: no declaration has it.
    """
    name = call.name.rsplit(".", 1)[-1].strip()
    inner = (other for other in calls if other.line == call.line and other.order < call.order and other.name == call.name)
    return None if call.receiver is None and any(inner) else name


@dataclass
class _Read:
    """What the prover read of the change, to say which touched function calls an operation it could not follow.

    `functions` and `operations` hold every function of every file the prover read, `irs` those files, `by_name` the
    change's symbol index by name. The index keyed by a language's reading of a name is built on first use.
    """

    functions: Mapping[tuple[str, str], FunctionIR]
    operations: Mapping[tuple[str, str], tuple[Operation, ...]]
    bindings: CallBindings
    irs: Mapping[str, tuple[FileIR, str]]
    by_name: Mapping[str, tuple[SymbolId, ...]]
    keyed: dict[str, dict[str, list[SymbolId]]] = field(default_factory=dict)

    def family(self, path: str) -> str:
        language = self.irs[path][0].language
        return _FAMILY.get(language, language)

    def named_once(self, key: tuple[str, str]) -> bool:
        """True when no other function of the key's file has its name: the prover reads one function per name."""
        return sum(function.name == key[1] for function in self.irs[key[0]][0].functions) == 1

    def lines_once(self, key: tuple[str, str]) -> bool:
        """True when no other function of the key's file starts and ends on the function's lines, which then name it
        (a one-line function and a callback written on its line share them). The module is not counted: no row asks
        about it, and a function that is the whole file has its lines."""
        lines = (self.functions[key].start_line, self.functions[key].end_line)
        functions = self.irs[key[0]][0].functions
        return sum((other.start_line, other.end_line) == lines for other in functions if other.name != "<module>") == 1

    def names_operation(self, name: str | None, path: str) -> bool:
        """True when a declaration of the name, in a file of the calling file's language family, holds an operation."""
        if name is None:
            return False
        language = self.irs[path][0].language
        key = _NAME_KEY.get(language, str)
        if language not in self.keyed:
            self.keyed[language] = {}
            for declared, symbols in self.by_name.items():
                self.keyed[language].setdefault(key(declared), []).extend(symbols)
        return any(
            self.operations.get((symbol.module, symbol.name)) and self.family(symbol.module) == self.family(path)
            for symbol in self.keyed[language].get(key(name), ())
        )

    def calls_unresolved(self, key: tuple[str, str]) -> bool:
        """True when a call of the function is bound to no single target and its name names a declaration that holds
        an operation (`names_operation`): a path follows exact bindings only, so no trace runs through that call."""
        function = self.functions[key]
        return any(
            not _exact(target_set) and self.names_operation(_called_name(call, function.calls), key[0])
            for call, target_set in _call_resolutions(key, function, self.bindings)
        )


def _unresolved_calls(
    touched: set[tuple[str, str]],
    functions: Mapping[tuple[str, str], FunctionIR],
    operations: Mapping[tuple[str, str], tuple[Operation, ...]],
    bindings: CallBindings,
    irs: Mapping[str, tuple[FileIR, str]],
    by_name: Mapping[str, tuple[SymbolId, ...]],
) -> list[dict[str, Any]]:
    """A `call_unresolved` record for each touched function whose calls the prover read and left unresolved
    (`_Read.calls_unresolved`), with its file and its first and last line as the IR has them. A row names a function by
    its declarator and the IR by its parser, and in JavaScript and TypeScript the two differ, so the trace producer
    identifies the function by its lines. A function whose name another function of its file shares has none: the
    prover keys a function by file and name and read only one of them (design.md Amendments 20 and 21). Nor has one
    whose lines another function shares: they would name two functions."""
    read = _Read(functions, operations, bindings, irs, by_name)
    located = [key for key in sorted(touched) if read.named_once(key) and read.lines_once(key) and read.calls_unresolved(key)]
    return [
        {
            "path": path,
            "function": name,
            "reason": "call_unresolved",
            "start_line": functions[path, name].start_line,
            "end_line": functions[path, name].end_line,
        }
        for path, name in located
    ]


def _resolution_bindings(
    readable: list[str],
    read_ir: Callable[[str], FileIR | None],
    functions: Mapping[tuple[str, str], FunctionIR],
    ctx: Context,
    reasons: Counter[str],
    degradations: list[dict[str, str]],
) -> CallBindings:
    """Parse every readable file and resolve all calls (Reqs 3.3/3.4)."""
    for path in readable:
        try:
            read_ir(path)
        except Exception as error:
            reasons[type(error).__name__] += 1
            degradations.append({"path": path, "reason": type(error).__name__})
    functions_by_module: dict[str, list[FunctionIR]] = {}
    for (module, _name), function_ir in functions.items():
        functions_by_module.setdefault(module, []).append(function_ir)
    return bind_calls(functions_by_module=functions_by_module, index=ctx.symbol_index)


def _exact_callers(bindings: CallBindings, ctx: Context, path: str, function: str) -> list[tuple[str, int]]:
    """Caller sites from exact bindings only; no bare-name fallback (Reqs 3.3/3.4)."""
    out = []
    for symbol in ctx.symbol_index.by_name.get(function, ()):
        if symbol.module != path:
            continue
        for binding in bindings.exact_callers(symbol):
            out.append((f"{binding.module}::{binding.function}", binding.line))
    return sorted(set(out))


def _targets_from_bindings(
    touched: set[tuple[str, str]],
    functions: Mapping[tuple[str, str], FunctionIR],
    bindings: CallBindings,
) -> set[tuple[str, str]]:
    """Targets join by resolved symbol identity, never by trailing name (Req 3.3)."""
    target_functions = set(touched)
    for key in touched:
        for call in functions[key].calls:
            for target_set in bindings.resolutions.get((key[0], key[1], call.line), ()):
                target_functions.update((symbol.module, symbol.name) for symbol in target_set.targets)
    return target_functions


def _path_judgment(
    result: Any,
    op: Operation,
    graphs: CfgDominance,
    facts: Any,
) -> PathJudgment:
    """Judge one operation on one path with the strict three-way algebra (Req 4.1-4.3)."""
    fact = next((f for f in facts.operations if f.id == op.fact_id), None)
    pairs_by_kind = {
        kind: tuple(
            (match_witness(witness, op, fact), graphs.evidence(witness, op)) for witness in result.discharges if witness.kind == kind
        )
        for kind in op.requires
    }
    return judgment_for_path(op, pairs_by_kind, Completeness(is_complete=True))


def _abstract_state(judgment: PathJudgment, op: Operation) -> AbstractTraceState:
    """Pair-level abstract state for a strict-mode trace (Req 9.2)."""
    matches = judgment.matches
    return AbstractTraceState(
        path_judgment=judgment,
        resource=parse_resource(op.resource),
        authority=parse_authority(None),
        resource_relation=_joined_relation(match.resource_relation for match in matches),
        authority_relation=_joined_relation(match.authority_relation for match in matches),
    )


def _joined_relation(relations: Iterator[EvidenceRelation]) -> EvidenceRelation:
    values = tuple(relations)
    if not values:
        return EvidenceRelation.NO
    joined = values[0]
    for value in values[1:]:
        joined = join_alternatives(joined, value)
    return joined


def _emit_unguarded(
    findings: dict[str, dict[str, Any]],
    op: Operation,
    aggregate: PathJudgment,
    record: Any,
    trace: dict[str, Any],
    entry_index: Mapping[str, Any],
    facts: Any,
    functions: Mapping[tuple[str, str], FunctionIR],
) -> None:
    """Emit one finding per missing kind for an unguarded aggregate (Req 4.4)."""
    if aggregate.judgment is not PairJudgment.UNGUARDED:
        return
    op_fact = next(fact for fact in facts.operations if fact.id == op.fact_id)
    fn = functions[op.path, op.function]
    calls = sorted(
        {
            trailing_name(call.name)
            for call in fn.calls
            if call.line == op.line and any(call.name == name or call.name.endswith("." + name) for name in op_fact.calls)
        }
    )
    entry_payload = asdict(entry_index[record.entry])
    hops = [list(hop) for hop in record.hops]
    for missing_kind in aggregate.missing:
        identity = f"obligation:{op.kind}:{op.path}:{op.line}:{missing_kind}"
        findings.setdefault(
            identity,
            dict(
                path=op.path,
                line=op.line,
                family="access_control",
                function=op.function,
                evidence=[
                    f"hops: {' -> '.join(node for node, _ in record.hops)}",
                    f"operation {op.fact_id} ({op.kind}) at {op.path}:{op.line}; missing {missing_kind}",
                    "judgment: unguarded (strict three-way mode)",
                ],
                id=identity,
                entry=entry_payload,
                hops=hops,
                operation=dict(id=op.fact_id, kind=op.kind, calls=calls, line=op.line),
                missing=missing_kind,
                label="unguarded_path",
                trace=trace,
            ),
        )


def _judgment_findings(
    judgments_by_op: Mapping[Operation, list[tuple[Any, PathJudgment]]],
    trace_by_op: Mapping[Operation, dict[str, Any]],
    entry_index: Mapping[str, Any],
    facts: Any,
    functions: Mapping[tuple[str, str], FunctionIR],
) -> tuple[dict[str, dict[str, Any]], PairJudgmentCounts]:
    """Aggregate per-path judgments per operation and emit unguarded findings only (Reqs 4.4-4.5, 11.5)."""
    findings: dict[str, dict[str, Any]] = {}
    aggregates: list[PathJudgment] = []
    for op, pairs in judgments_by_op.items():
        aggregate = aggregate_judgments(tuple(judgment for _, judgment in pairs))
        aggregates.append(aggregate)
        record, _ = pairs[0]
        _emit_unguarded(findings, op, aggregate, record, trace_by_op[op], entry_index, facts, functions)
    return findings, count_pair_judgments(tuple(aggregate.judgment for aggregate in aggregates))


def prove_change(
    root: Path,
    change: Mapping[str, Any],
    ctx: Context | None = None,
    *,
    max_depth: int = 3,
    judgment_mode: bool = False,
) -> ProverResult:
    """Check touched head functions and their direct operation-bearing callees, with no model."""
    if max_depth < 0:
        raise ValueError("invalid path depth")
    root = Path(root)
    ctx = ctx if ctx is not None else Context(root, change)
    ctx.verify_head()
    facts, flow = load_obligation_facts(), load_facts()
    reasons: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    frameworks: Counter[str] = Counter()
    degradations: list[dict[str, Any]] = []
    location_reasons: list[dict[str, Any]] = []
    trace_nodes: list[tuple[tuple[str, int, int], ...]] = []
    touched: set[tuple[str, str]] = set()
    functions: dict[tuple[str, str], FunctionIR] = {}
    operations: dict[tuple[str, str], tuple[Operation, ...]] = {}
    irs: dict[str, tuple[FileIR, str]] = {}
    failed: set[str] = set()
    readable: list[str] = []
    targets: list[FileTarget] = []

    # Read each product file once through the shared cache. Build mapping targets from that text.
    for path in ctx.product_files:
        try:
            text = ctx.read(path)
            language = source.canonical_language(detect_language(root / path))
            languages[language] += 1
            targets.append(FileTarget(path, str(root / path), language, count_loc(text), detect_tags(path, language, text), False, [], []))
            readable.append(path)
        except Exception as error:
            failed.add(path)
            reasons[type(error).__name__] += 1
            degradations.append({"path": path, "reason": type(error).__name__})
    for config in mapping.framework_config_paths(root):
        try:
            ctx.read(config)
        except Exception as error:
            degradations.append({"path": config, "reason": type(error).__name__})
    if "entry_points" not in ctx.__dict__:
        ctx.__dict__["entry_points"] = mapping.analyze_entry_points(root, targets, texts=ctx.texts, include_manifests=False)
    entries = [
        entry
        for entry in ctx.entry_points
        if entry.function_name and entry.defines_handler and entry.line is not None and entry.kind == "route"
    ]
    recognised = {entry.path for entry in entries}
    handlers_of: dict[str, dict[str, str]] = {}
    framework_files: set[tuple[str, str]] = set()
    for entry in entries:
        framework = mapping.entry_framework(entry)
        if framework is None:
            framework = source.canonical_language(detect_language(root / entry.path))
        framework_files.add((entry.path, framework))
        handlers_of.setdefault(entry.path, {})[str(entry.function_name)] = framework
    frameworks.update(framework for _, framework in framework_files)

    def read_ir(path: str) -> FileIR | None:
        if path in failed:
            return None
        if path in irs:
            return irs[path][0]
        try:
            ir, text = ctx.ir(path), ctx.read(path)
            aliases = {e.line: e.function_name for e in entries if e.path == path and mapping.entry_framework(e) == "remix"}
            ir = replace(
                ir,
                functions=tuple(
                    replace(fn, name=str(aliases[fn.start_line])) if fn.name == "<anon>" and fn.start_line in aliases else fn
                    for fn in ir.functions
                ),
            )
            if not ir.parse_ok:
                _note(reasons, location_reasons, "language_unsupported" if ir.reason == "language_unsupported" else "parse_failed", path)
                failed.add(path)
                return None
            if not facts.for_language(ir.language).operations:
                _note(reasons, location_reasons, "no_facts", path)
                failed.add(path)
                return None
            irs[path] = ir, text
            ctx.spans.setdefault(path, source.ranges_from_ir(ir, text))
            found = find_operations(ir, facts.for_language(ir.language), text=text, handlers_of=handlers_of.get(path))
            for fn in ir.functions:
                if fn.name != "<module>":
                    functions[path, fn.name] = fn
                    operations[path, fn.name] = tuple(op for op in found if op.function == fn.name)
            return ir
        except Exception as error:
            reasons[type(error).__name__] += 1
            failed.add(path)
            degradations.append({"path": path, "reason": type(error).__name__})
            return None

    for file in change.get("files", ()):
        path = str(file["path"])
        _safe_path(root, path)
        reason = source.generated_reason(root, path)
        if reason:
            reasons[reason] += 1
            continue
        ir = read_ir(path)
        if ir is None:
            continue
        selected = [
            fn
            for fn in ir.functions
            if fn.name != "<module>" and any(fn.start_line <= end and start <= fn.end_line for start, end in file.get("head_lines", ()))
        ]
        touched.update((path, fn.name) for fn in selected)
        if file.get("head_lines") and not selected:
            reasons["function_unavailable"] += 1

    # Full IR coverage first: conservative resolution (Req 3.3/3.4) needs every readable file parsed.
    bindings = _resolution_bindings(readable, read_ir, functions, ctx, reasons, degradations)

    # Conservative caller resolution: only exact (complete, single-target) bindings supply callers;
    # the global bare-name index fallback is removed from the prover path (Req 3.3/3.4).
    def callers(path: str, function: str) -> list[tuple[str, int]]:
        return _exact_callers(bindings, ctx, path, function)

    target_functions = _targets_from_bindings(touched, functions, bindings)
    paths, unreached = compose_paths(
        callers=callers, entries={f"{e.path}::{e.function_name}" for e in entries}, targets=sorted(target_functions), max_depth=max_depth
    )
    # Handler obligations fill gaps in the call inventory. Preserve the established call-site verdict
    # when that entry already reaches a listed operation, including one in a directly called helper.
    handler_ids = {fact.id for fact in facts.operations if fact.handlers}
    for record in paths:
        target_path, _, target_name = record.hops[-1][0].rpartition("::")
        if any(op.fact_id not in handler_ids for op in operations.get((target_path, target_name), ())):
            entry_path, _, entry_name = record.entry.rpartition("::")
            if handlers_of.get(entry_path, {}).get(entry_name) != "remix":
                handlers_of[entry_path].pop(entry_name, None)
    for (path, name), ops in operations.items():
        if name not in handlers_of.get(path, {}):
            operations[path, name] = tuple(op for op in ops if op.fact_id not in handler_ids)
    path_nodes = {node for record in paths for node, _ in record.hops}
    for node in path_nodes:
        read_ir(node.rpartition("::")[0])
    for node in unreached:
        path = node.rpartition("::")[0]
        reasons["unreached" if path in recognised else "framework_unrecognised"] += 1
    location_reasons.extend(_unresolved_calls(touched, functions, operations, bindings, irs, ctx.symbol_index.by_name))
    entry_index = {f"{e.path}::{e.function_name}": e for e in entries}
    policy = load_declared_policy(_safe_path(root, DEFAULT_POLICY_RELPATH.as_posix()))
    handler_ends: dict[Operation, int] = {}
    for (path, name), ops in operations.items():
        fn = functions[path, name]
        returns = [
            index
            for index, line in enumerate(ctx.texts[path].splitlines(), 1)
            if fn.start_line <= index <= fn.end_line and re.match(r"^\s*return\b", line)
        ]
        for op in ops:
            if op.fact_id in handler_ids:
                handler_ends[op] = returns[-1] if returns else fn.end_line + 1
    graphs = CfgDominance(ctx.texts, _Graphs(irs))
    dominance = _HandlerDominance(graphs, handler_ends)
    extra_witnesses: list[Discharge] = []
    for language in ("php", "python"):
        try:
            extra_witnesses.extend(witnesses(root=root, texts=ctx.texts, entries=entries, language=language))
        except Exception as error:
            degradations.append({"stage": "enforcement", "reason": type(error).__name__})
    # Boolean permission predicates need an exit; they are not throwing guards.
    for op in handler_ends:
        ir, text = irs[op.path]
        for witness in find_discharges(ir, facts.for_language(ir.language), flow.for_language(ir.language), text=text):
            if (
                witness.function == op.function
                and witness.kind == "ownership_check"
                and dominance.dominates(witness, op, None)
                and handlers_of.get(op.path, {}).get(op.function) == "stapler"
            ):
                extra_witnesses.append(replace(witness, kind="path_guard"))
    findings: dict[str, dict[str, Any]] = {}
    judgments_by_op: dict[Operation, list[tuple[Any, PathJudgment]]] = {}
    trace_by_op: dict[Operation, dict[str, Any]] = {}
    traces: list[dict[str, Any]] = []
    checked: set[Operation] = set()
    undischarged: set[Operation] = set()
    for record in paths:
        needed_files = {path for path, _ in touched} | {node.rpartition("::")[0] for node, _ in record.hops}
        path_irs = {path: irs[path] for path in sorted(needed_files) if path in irs}
        if len(path_irs) != len(needed_files):
            continue
        result = check_obligations(
            irs=path_irs,
            entries=entries,
            facts=facts,
            flow_facts=flow,
            policy=policy,
            paths=[record],
            dominance=dominance,
            store_shapes=(),
            min_siblings=3,
            extra_witnesses=extra_witnesses,
            handlers_of=handlers_of,
            assume_entries_protected=True,
        )
        degradations.extend(result.degradations)
        target_path, _, target_name = record.hops[-1][0].rpartition("::")
        pair_traces: dict[Operation, dict[str, Any]] = {}
        for op in operations.get((target_path, target_name), ()):
            checked.add(op)
            if judgment_mode:
                judgment = _path_judgment(result, op, graphs, facts)
                judgments_by_op.setdefault(op, []).append((record, judgment))
                if judgment.judgment is PairJudgment.UNGUARDED:
                    undischarged.add(op)
                trace_entry = entry_index[record.entry]
                route = _route_path(op, ctx.texts[op.path]) or trace_entry.name
                declared_access = policy.route_access(route) if policy is not None and route else None
                trace = build_trace(
                    path=record,
                    entry=trace_entry,
                    access=declared_access,
                    operation=op,
                    irs=path_irs,
                    facts=facts,
                    witnesses=result.discharges,
                    dominance=dominance,
                    dominating=(),
                    missing=judgment.missing[0] if judgment.missing else None,
                    abstract_state=_abstract_state(judgment, op),
                ).record()
                traces.append(trace)
                trace_nodes.append(
                    tuple(
                        (path, functions[path, name].start_line, functions[path, name].end_line)
                        for node, _ in record.hops
                        for path, _, name in (node.rpartition("::"),)
                    )
                )
                trace_by_op[op] = trace
                continue
            # Silence from a public premise is not evidence that a check dominated the operation.
            dominated = {
                w.kind
                for w in result.discharges
                if w.kind in op.requires
                and valid_witness(w)
                and dominance.dominates(w, op, record)
                and (_relevant(w, op) or _on_caller_hop(w, record, op, dominance))
            }
            if (set(op.requires) - dominated) if op.fact_id in handler_ids else not dominated:
                undischarged.add(op)
            missing = next((finding.missing for finding in result.findings if finding.operation == op), None)
            trace_entry = entry_index[record.entry]
            route = _route_path(op, ctx.texts[op.path]) or trace_entry.name
            declared_access = policy.route_access(route) if policy is not None and route else None
            trace = build_trace(
                path=record,
                entry=trace_entry,
                access=declared_access,
                operation=op,
                irs=path_irs,
                facts=facts,
                witnesses=result.discharges,
                dominance=dominance,
                dominating=tuple(sorted(dominated)),
                missing=missing,
            ).record()
            traces.append(trace)
            trace_nodes.append(
                tuple(
                    (path, functions[path, name].start_line, functions[path, name].end_line)
                    for node, _ in record.hops
                    for path, _, name in (node.rpartition("::"),)
                )
            )
            pair_traces[op] = trace
        for finding in result.findings if not judgment_mode else ():
            op = finding.operation
            identity = f"obligation:{op.kind}:{op.path}:{op.line}:{finding.missing}"
            op_fact = next(fact for fact in facts.operations if fact.id == op.fact_id)
            fn = functions[op.path, op.function]
            calls = sorted(
                {
                    trailing_name(call.name)
                    for call in fn.calls
                    if call.line == op.line and any(call.name == name or call.name.endswith("." + name) for name in op_fact.calls)
                }
            )
            entry_payload = asdict(entry_index[record.entry])
            hops = [list(hop) for hop in record.hops]
            findings.setdefault(
                identity,
                dict(
                    path=op.path,
                    line=op.line,
                    family="access_control",
                    function=op.function,
                    evidence=[
                        *finding.evidence,
                        f"hops: {' -> '.join(node for node, _ in record.hops)}",
                        f"operation {op.fact_id} ({op.kind}) at {op.path}:{op.line}; missing {finding.missing}",
                    ],
                    id=identity,
                    entry=entry_payload,
                    hops=hops,
                    operation=dict(id=op.fact_id, kind=op.kind, calls=calls, line=op.line),
                    missing=finding.missing,
                    label=finding.label,
                    trace=pair_traces[op],
                ),
            )
    degradations.extend(graphs.degradations)
    pair_counts = PairJudgmentCounts()
    if judgment_mode:
        judgment_findings, pair_counts = _judgment_findings(judgments_by_op, trace_by_op, entry_index, facts, functions)
        findings.update(judgment_findings)
    coverage = Coverage(
        dict(languages),
        dict(frameworks),
        len(entries),
        len({record.hops[-1][0] for record in paths} & {f"{path}::{name}" for path, name in touched}),
        len(set(unreached) & {f"{path}::{name}" for path, name in touched}),
        len(checked),
        len(checked - undischarged),
        dict(reasons),
        resolution_counts=dict(bindings.counts),
        pair_judgments=pair_counts,
    )
    return ProverResult(
        tuple(findings.values()),
        coverage,
        tuple(degradations),
        tuple(traces),
        trace_nodes=tuple(trace_nodes),
        location_reasons=tuple(location_reasons),
    )


class _HandlerDominance:
    """Judge a handler's internal guard at the handler's end while retaining its declaration as the finding location.

    Call operations are judged as the inner dominance judges them. The checker default and OrderDominance are unchanged.
    """

    def __init__(self, inner: CfgDominance, handler_ends: Mapping[Operation, int]) -> None:
        self.inner = inner
        self.handler_ends = handler_ends

    def _measured(self, operation: Operation) -> Operation:
        end = self.handler_ends.get(operation)
        return replace(operation, line=end) if end is not None else operation

    def dominates(self, witness: Discharge, operation: Operation, path: object | None) -> bool:
        return self.inner.dominates(witness, self._measured(operation), path)

    def relation(self, witness: Discharge, operation: Operation) -> str:
        return self.inner.relation(witness, self._measured(operation))

    def effect(self, witness: Discharge, operation: Operation) -> str:
        return self.inner.effect(witness, self._measured(operation))

    def context(self, operation: Operation) -> ControlContext:
        return self.inner.context(self._measured(operation))


class _Graphs(Mapping[tuple[str, str], tuple[FunctionCfg, ...]]):
    """Control-flow graphs of the parsed files' functions, built on first use and keyed by (path, function)."""

    def __init__(self, irs: Mapping[str, tuple[FileIR, str]]) -> None:
        self._irs = irs
        self._built: dict[str, dict[str, tuple[FunctionCfg, ...]]] = {}

    def _file(self, path: str) -> dict[str, tuple[FunctionCfg, ...]]:
        if path not in self._built:
            graphs: dict[str, list[FunctionCfg]] = {}
            if path in self._irs:
                ir, text = self._irs[path]
                nodes = parse_function_nodes(path, text, ir.language)
                by_line: dict[int, list[Any]] = {}
                for node in nodes:
                    by_line.setdefault(int(node.start_point[0]) + 1, []).append(node)
                for fn in ir.functions:
                    found = [node for node in by_line.get(fn.start_line, ()) if int(node.end_point[0]) + 1 == fn.end_line]
                    if len(found) == 1:
                        graphs.setdefault(fn.name, []).append(FunctionCfg.from_cst(found[0], ir.language))
            self._built[path] = {name: tuple(items) for name, items in graphs.items()}
        return self._built[path]

    def __getitem__(self, key: tuple[str, str]) -> tuple[FunctionCfg, ...]:
        return self._file(key[0])[key[1]]

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter([(path, name) for path in self._irs for name in self._file(path)])

    def __len__(self) -> int:
        return sum(len(self._file(path)) for path in self._irs)
