"""Local Python static-analysis adapter. Target files are parsed as data."""
import ast


ENGINE_VERSION = "witchdog-python-ast/1"
RULESET_VERSION = "1"
# Reviewed as part of the scanner release. Changes require a rule-set version bump.
RULES = {
    ("pickle", "load"): (
        "D09-PY-PICKLE", "Review whether data passed to pickle can be influenced by an untrusted source"
    ),
    ("pickle", "loads"): (
        "D09-PY-PICKLE", "Review whether data passed to pickle can be influenced by an untrusted source"
    ),
    ("yaml", "unsafe_load"): (
        "D09-PY-YAML", "Review whether data passed to the unsafe YAML loader can be influenced by an untrusted source"
    ),
    ("yaml", "unsafe_load_all"): (
        "D09-PY-YAML", "Review whether data passed to the unsafe YAML loader can be influenced by an untrusted source"
    ),
}


def findings(raw):
    tree = ast.parse(raw, feature_version=(3, 11))
    known_modules = {module for module, _ in RULES}
    modules, functions, calls = {}, {}, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                if name.name in known_modules:
                    modules[name.asname or name.name] = name.name
        elif isinstance(node, ast.ImportFrom) and not node.level:
            for name in node.names:
                if (node.module, name.name) in RULES:
                    functions[name.asname or name.name] = (node.module, name.name)
        elif isinstance(node, ast.Call):
            calls.append(node)
    results = set()
    for node in calls:
        func = node.func
        if isinstance(func, ast.Name):
            rule = RULES.get(functions.get(func.id))
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            rule = RULES.get((modules.get(func.value.id), func.attr))
        else:
            continue
        if rule:
            results.add((rule[0], "WARN", node.lineno, rule[1]))
    return sorted(results, key=lambda item: (item[2], item[0]))
