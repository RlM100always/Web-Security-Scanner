#!/usr/bin/env python3
from pathlib import Path
import gzip
import runpy
import sys
import tempfile

source = Path(__file__).with_suffix(".py.gz")
with tempfile.NamedTemporaryFile(suffix=".py", delete=False) as handle:
    handle.write(gzip.decompress(source.read_bytes()))
    temporary_script = Path(handle.name)
sys.argv[0] = str(temporary_script)
try:
    runpy.run_path(str(temporary_script), run_name="__main__")
finally:
    temporary_script.unlink(missing_ok=True)
