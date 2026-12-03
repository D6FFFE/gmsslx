"""
GMSSLX - Extended GMSSL Library

A second development based on the original GMSSL library.
The original gmssl library is no longer actively maintained,
so this fork (gmsslx) includes critical security fixes and improvements.

Key improvements in gmsslx:
- Security fixes for SM2 encryption/decryption
- Unified interface: all public functions accept bytes input
- Type annotations for better IDE support and type checking
- Internal algorithm optimization while maintaining compatibility

Version: 3.2.2.post1
Based on: gmssl 3.2.2

Usage:
    from gmsslx.sm2 import CryptSM2
    from gmsslx.sm3 import sm3_hash
    from gmsslx.sm4 import CryptSM4
"""

__version__ = '3.2.2.post1'  # post1 release - extended fork with security fixes
__author__ = 'GMSSLX Contributors'
__license__ = 'MIT'

# GMSSLX: This is a fork/extension of the original gmssl library
# Original repository: https://github.com/duanhongyi/gmssl
