"""setuptools shim registering the cffi API-mode extension.

Metadata lives in ``pyproject.toml`` (PEP 621); this file exists only to pass
``cffi_modules`` -- the documented cffi + setuptools hook -- so that
``pip install -e .`` compiles ``combolite_serve/_build.py:ffibuilder`` into the
``combolite_serve._cdbs`` extension, linking the merged ``cdbs_abi`` library.
"""

from setuptools import setup

setup(cffi_modules=["combolite_serve/_build.py:ffibuilder"])
