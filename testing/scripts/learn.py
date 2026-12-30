"""netbase-learn as a module, for the tests that look inside."""

import importlib.machinery
import importlib.util
import shutil
import sys

loader = importlib.machinery.SourceFileLoader("learn", shutil.which("netbase-learn"))
program = importlib.util.module_from_spec(importlib.util.spec_from_loader("learn", loader))
sys.modules["learn"] = program
loader.exec_module(program)
