from pathlib import Path

from setuptools import find_packages, setup


README = (Path(__file__).resolve().parent / "README.md").read_text(encoding="utf-8")

setup(
    name="gmsslx",
    version="3.2.2.post1",
    description="Pure-Python SM2/SM3/SM4 implementation",
    long_description=README,
    long_description_content_type="text/markdown",
    author="duanhongyi",
    author_email="duanhyi@gmail.com",
    url="https://github.com/d6fffe/gmsslx",
    project_urls={
        "Source": "https://github.com/d6fffe/gmsslx",
        "Issues": "https://github.com/d6fffe/gmsslx/issues",
        "Upstream": "https://github.com/py-gmssl/py-gmssl",
    },
    packages=find_packages(include=["gmsslx", "gmsslx.*"]),
    include_package_data=True,
    python_requires=">=3.6",
    install_requires=["pycryptodomex"],
    license="MIT",
    classifiers=[
        "Programming Language :: Python :: 3",
        "Operating System :: OS Independent",
        "Topic :: Security :: Cryptography",
    ],
)
