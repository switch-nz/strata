"""Every `<name>_mod.` a module calls must be bound in that module.

engine/server.py called browser_mod (the SQLite viewer's browser-kind
detection and the browser-history scan) without ever importing it, so
both failed with NameError. Nothing exercised those paths, so this checks
statically instead, for every engine module.
"""
import ast
import importlib
import os
import unittest

ENGINE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "engine")


def _engine_modules():
    for root, _dirs, files in os.walk(ENGINE):
        for f in sorted(files):
            if f.endswith(".py"):
                rel = os.path.relpath(os.path.join(root, f), os.path.dirname(ENGINE))
                yield rel[:-3].replace(os.sep, ".").replace(".__init__", "")


class ModuleAliasesAreBound(unittest.TestCase):

    def test_every_mod_alias_used_is_bound(self):
        missing = []
        for name in _engine_modules():
            path = os.path.join(os.path.dirname(ENGINE), *name.split(".")) + ".py"
            if not os.path.exists(path):
                path = os.path.join(os.path.dirname(ENGINE), *name.split("."), "__init__.py")
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            used = {n.value.id for n in ast.walk(tree)
                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                    and n.value.id.endswith("_mod")}
            if not used:
                continue
            # Names bound anywhere in the module (imports inside functions
            # count), plus the module's globals once imported.
            bound = set()
            for n in ast.walk(tree):
                if isinstance(n, (ast.Import, ast.ImportFrom)):
                    bound.update(a.asname or a.name.split(".")[0] for a in n.names)
                elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    bound.add(n.id)
                elif isinstance(n, ast.arg):
                    bound.add(n.arg)
            mod = importlib.import_module(name)
            for u in sorted(used):
                if u not in bound and not hasattr(mod, u):
                    missing.append("%s: %s" % (name, u))
        self.assertEqual(missing, [])

    def test_every_name_taken_from_an_engine_module_is_there(self):
        """/api/artifacts and /api/triage failed on every image for three
        releases, as volume.NOT_READ had gone and the server still used it."""
        missing = []
        for name in _engine_modules():
            mod = importlib.import_module(name)
            with open(mod.__file__, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            package = name if os.path.basename(mod.__file__) == "__init__.py" \
                else name.rpartition(".")[0]
            alias = {}
            for n in ast.walk(tree):
                if not isinstance(n, ast.ImportFrom) or not n.level:
                    continue
                base = package.split(".")
                base = ".".join(base[:len(base) - n.level + 1])
                if n.module:
                    base += "." + n.module
                for a in n.names:
                    try:
                        found = importlib.import_module(base + "." + a.name)
                    except ImportError:
                        if not hasattr(importlib.import_module(base), a.name):
                            missing.append("%s: %s.%s" % (name, base, a.name))
                        continue
                    alias.setdefault(a.asname or a.name, set()).add(found)
            for n in ast.walk(tree):
                if isinstance(n, ast.Attribute) and \
                        isinstance(n.value, ast.Name) and \
                        isinstance(n.ctx, ast.Load) and n.value.id in alias \
                        and not any(hasattr(m, n.attr)
                                    for m in alias[n.value.id]):
                    missing.append("%s:%d: %s.%s" % (
                        name, n.lineno, n.value.id, n.attr))
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
