# Lets plain pytest import the collection as ansible_collections.magicdns.dns (ansible-test does this itself).
import os
import sys
import tempfile

try:
    import ansible_collections.magicdns.dns  # noqa: F401  pylint: disable=unused-import
except ImportError:
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    shim = tempfile.mkdtemp()
    os.makedirs(os.path.join(shim, 'ansible_collections', 'magicdns'))
    os.symlink(root, os.path.join(shim, 'ansible_collections', 'magicdns', 'dns'))
    sys.path.insert(0, shim)
