import secrets
from typing import List, Union


# GMSSLX: Fix func-1 - Replace lambda xor with validated xor_safe
# Original: xor = lambda a, b:list(map(lambda x, y: x ^ y, a, b))
# Removed - Use xor_safe instead for length validation
def xor(a: Union[List[int], bytes], b: Union[List[int], bytes]) -> List[int]:
    """Bitwise XOR of two sequences with length validation.
    
    Original lambda implementation silently truncated to shortest length,
    causing data loss. This function requires both sequences to have identical length.
    
    Args:
        a: First sequence (list of int or bytes)
        b: Second sequence (list of int or bytes)
        
    Returns:
        List[int]: XOR result as list of integers
        
    Raises:
        ValueError: If sequences have different lengths
    """
    if len(a) != len(b):
        raise ValueError(f"xor: length mismatch {len(a)} vs {len(b)}")
    return list(map(lambda x, y: x ^ y, a, b))


def rotl(x: int, n: int) -> int:
    """Left rotate 32-bit integer by n bits.
    
    Args:
        x: 32-bit integer to rotate
        n: Number of bits to rotate left
        
    Returns:
        int: Rotated 32-bit value
    """
    return ((x << n) & 0xffffffff) | ((x >> (32 - n)) & 0xffffffff)


def get_uint32_be(key_data: Union[List[int], bytes]) -> int:
    """Convert 4-byte big-endian sequence to 32-bit unsigned integer.
    
    Args:
        key_data: List or bytes of 4 integers [b0, b1, b2, b3]
        
    Returns:
        int: 32-bit unsigned integer
    """
    return ((key_data[0] << 24) | (key_data[1] << 16) | (key_data[2] << 8) | (key_data[3]))


def put_uint32_be(n: int) -> List[int]:
    """Convert 32-bit unsigned integer to 4-byte big-endian list.
    
    Args:
        n: 32-bit unsigned integer
        
    Returns:
        List[int]: 4-byte list in big-endian order [b0, b1, b2, b3]
    """
    return [((n >> 24) & 0xff), ((n >> 16) & 0xff), ((n >> 8) & 0xff), ((n) & 0xff)]


NoPadding = 0
ISO9797M2 = 2
PKCS7 = 3
PBOC = 4
ISO10126 = 5
ANSI_X923 = 6


def _validate_padding(data: bytes, block: int, padding_mode: int) -> None:
    if not isinstance(data, bytes):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if not isinstance(block, int) or not 1 <= block <= 255:
        raise ValueError(f"block size must be between 1 and 255, got {block}")
    if padding_mode not in (NoPadding, ISO9797M2, PKCS7, PBOC, ISO10126, ANSI_X923):
        raise ValueError(f"unsupported padding mode: {padding_mode}")


def padding(data: bytes, block: int = 16, padding_mode: int = PKCS7) -> bytes:
    """Pad bytes to a block boundary using the selected mode (default PKCS#7)."""
    _validate_padding(data, block, padding_mode)
    if padding_mode == NoPadding:
        if len(data) % block:
            raise ValueError("data length must be a multiple of the block size without padding")
        return data

    pad_len = block - (len(data) % block)
    if padding_mode == PKCS7:
        return data + bytes([pad_len]) * pad_len
    # PBOC and ISO/IEC 7816-4 both add a full block for aligned data.
    if padding_mode in (ISO9797M2, PBOC):
        return data + b'\x80' + b'\x00' * (pad_len - 1)
    if padding_mode == ISO10126:
        return data + secrets.token_bytes(pad_len - 1) + bytes([pad_len])
    return data + b'\x00' * (pad_len - 1) + bytes([pad_len])


def unpadding(data: bytes, block: int = 16, padding_mode: int = PKCS7) -> bytes:
    """Remove and validate padding using the selected mode (default PKCS#7)."""
    _validate_padding(data, block, padding_mode)
    if len(data) % block:
        raise ValueError(f"unpadding: data length {len(data)} not block-aligned ({block})")
    if padding_mode == NoPadding:
        return data
    if not data:
        raise ValueError("unpadding: padded data cannot be empty")
    if padding_mode in (ISO9797M2, PBOC):
        last_block = data[-block:]
        marker = last_block.rstrip(b'\x00')
        if not marker or marker[-1] != 0x80:
            raise ValueError("invalid ISO9797M2 padding")
        return data[:len(data) - len(last_block) + len(marker) - 1]

    pad_len = data[-1]
    if not (1 <= pad_len <= block):
        raise ValueError(f"unpadding: pad_len={pad_len} not in range [1, {block}]")
    if padding_mode == PKCS7 and data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS7 padding")
    if padding_mode == ANSI_X923 and data[-pad_len:-1] != b'\x00' * (pad_len - 1):
        raise ValueError("invalid ANSI X9.23 padding")
    return data[:-pad_len]


# GMSSLX: Fix #2 - Use secrets module for cryptographically secure random generation.
# Original: random_hex = lambda x: ''.join([choice('0123456789abcdef') for _ in range(x)])
# Using secrets.token_hex() which is designed for cryptographic purposes
def random_hex(x: int) -> str:
    """Generate x hex characters using cryptographically secure random bytes.
    
    Uses secrets.token_hex() which is explicitly designed for cryptographic use,
    significantly safer than random.choice() or os.urandom() alone for this purpose.
    
    Args:
        x: Number of hex characters to generate
        
    Returns:
        str: Hex string of length x (lowercase)
    """
    # secrets.token_hex(n) returns 2*n hex characters
    num_bytes = (x + 1) // 2
    hex_str = secrets.token_hex(num_bytes)
    return hex_str[:x]
