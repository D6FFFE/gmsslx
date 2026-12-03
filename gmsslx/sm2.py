import binascii
from typing import Optional, Dict, cast
from . import sm3, func
from Cryptodome.Util.asn1 import DerSequence, DerInteger
from binascii import unhexlify
# 选择素域，设置椭圆曲线参数

default_ecc_table = {
    'n': 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123',
    'p': 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF',
    'g': '32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7'
         'bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0',
    'a': 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC',
    'b': '28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93',
}


class CryptSM2(object):

    def __init__(self, private_key: str, public_key: str, ecc_table: Optional[Dict[str, str]] = None, mode: int = 1, asn1: bool = False) -> None:
        """
        GMSSLX: Fix #3 - Replace lstrip with proper prefix removal.
        Original: self.public_key = public_key.lstrip("04") if public_key.startswith("04") else public_key
        
        Args:
            private_key: Hex string of private key
            public_key: Hex string of public key (with or without "04" prefix)
            ecc_table: ECC parameters dictionary (default: default_ecc_table)
            mode: Encryption mode - 0 (C1C2C3) or 1 (C1C3C2, default)
            asn1: Whether to use ASN1 encoding for signature
        """
        self.private_key = private_key
        # GMSSLX: Fix #3 - Use slicing instead of lstrip() to avoid removing leading zeros from key
        # Also check length to ensure "04" is a real prefix, not just the first character
        # Public key should be: "04" + x (128 hex chars) + y (128 hex chars) = 130 chars minimum
        if public_key.startswith("04") and len(public_key) >= 130:
            self.public_key = public_key[2:]
        else:
            self.public_key = public_key
        if ecc_table is None:
            ecc_table = default_ecc_table
        self.para_len = len(ecc_table['n'])
        self.ecc_a3 = (
            int(ecc_table['a'], base=16) + 3) % int(ecc_table['p'], base=16)
        self.ecc_table = ecc_table
        assert mode in (0, 1), 'mode must be one of (0, 1)'
        self.mode = mode
        self.asn1 = asn1

    def _kg(self, k: int, Point: str) -> Optional[str]:
        # GMSSLX: Fix #5 - Handle zero scalar case (should return point at infinity, not input point)
        if k == 0:
            return None
        
        Point = '%s%s' % (Point, '1')
        mask_str = '8'
        for _ in range(self.para_len - 1):
            mask_str += '0'
        mask = int(mask_str, 16)
        Temp = Point
        flag = False
        for _ in range(self.para_len * 4):
            if flag:
                result = self._double_point(Temp)
                if result is not None:
                    Temp = result
            if (k & mask) != 0:
                if flag:
                    result = self._add_point(Temp, Point)
                    if result is not None:
                        Temp = result
                else:
                    flag = True
                    Temp = Point
            k = k << 1
        return self._convert_jacb_to_nor(Temp)

    def _double_point(self, Point: str) -> Optional[str]:
        l = len(Point)
        len_2 = 2 * self.para_len
        if l < self.para_len * 2:
            return None
        else:
            x1 = int(Point[0:self.para_len], 16)
            y1 = int(Point[self.para_len:len_2], 16)
            if l == len_2:
                z1 = 1
            else:
                z1 = int(Point[len_2:], 16)

            T6 = (z1 * z1) % int(self.ecc_table['p'], base=16)
            T2 = (y1 * y1) % int(self.ecc_table['p'], base=16)
            T3 = (x1 + T6) % int(self.ecc_table['p'], base=16)
            T4 = (x1 - T6) % int(self.ecc_table['p'], base=16)
            T1 = (T3 * T4) % int(self.ecc_table['p'], base=16)
            T3 = (y1 * z1) % int(self.ecc_table['p'], base=16)
            T4 = (T2 * 8) % int(self.ecc_table['p'], base=16)
            T5 = (x1 * T4) % int(self.ecc_table['p'], base=16)
            T1 = (T1 * 3) % int(self.ecc_table['p'], base=16)
            T6 = (T6 * T6) % int(self.ecc_table['p'], base=16)
            T6 = (self.ecc_a3 * T6) % int(self.ecc_table['p'], base=16)
            T1 = (T1 + T6) % int(self.ecc_table['p'], base=16)
            z3 = (T3 + T3) % int(self.ecc_table['p'], base=16)
            T3 = (T1 * T1) % int(self.ecc_table['p'], base=16)
            T2 = (T2 * T4) % int(self.ecc_table['p'], base=16)
            x3 = (T3 - T5) % int(self.ecc_table['p'], base=16)

            if (T5 % 2) == 1:
                T4 = (T5 + ((T5 + int(self.ecc_table['p'], base=16)) >> 1) - T3) % int(
                    self.ecc_table['p'], base=16)
            else:
                T4 = (T5 + (T5 >> 1) - T3) % int(self.ecc_table['p'], base=16)

            T1 = (T1 * T4) % int(self.ecc_table['p'], base=16)
            y3 = (T1 - T2) % int(self.ecc_table['p'], base=16)

            form = '%%0%dx' % self.para_len
            form = form * 3
            return form % (x3, y3, z3)

    def _add_point(self, P1: str, P2: str) -> Optional[str]:
        len_2 = 2 * self.para_len
        l1 = len(P1)
        l2 = len(P2)
        if (l1 < len_2) or (l2 < len_2):
            return None
        else:
            X1 = int(P1[0:self.para_len], 16)
            Y1 = int(P1[self.para_len:len_2], 16)
            if (l1 == len_2):
                Z1 = 1
            else:
                Z1 = int(P1[len_2:], 16)
            x2 = int(P2[0:self.para_len], 16)
            y2 = int(P2[self.para_len:len_2], 16)

            T1 = (Z1 * Z1) % int(self.ecc_table['p'], base=16)
            T2 = (y2 * Z1) % int(self.ecc_table['p'], base=16)
            T3 = (x2 * T1) % int(self.ecc_table['p'], base=16)
            T1 = (T1 * T2) % int(self.ecc_table['p'], base=16)
            T2 = (T3 - X1) % int(self.ecc_table['p'], base=16)
            T3 = (T3 + X1) % int(self.ecc_table['p'], base=16)
            T4 = (T2 * T2) % int(self.ecc_table['p'], base=16)
            T1 = (T1 - Y1) % int(self.ecc_table['p'], base=16)
            Z3 = (Z1 * T2) % int(self.ecc_table['p'], base=16)
            T2 = (T2 * T4) % int(self.ecc_table['p'], base=16)
            T3 = (T3 * T4) % int(self.ecc_table['p'], base=16)
            T5 = (T1 * T1) % int(self.ecc_table['p'], base=16)
            T4 = (X1 * T4) % int(self.ecc_table['p'], base=16)
            X3 = (T5 - T3) % int(self.ecc_table['p'], base=16)
            T2 = (Y1 * T2) % int(self.ecc_table['p'], base=16)
            T3 = (T4 - X3) % int(self.ecc_table['p'], base=16)
            T1 = (T1 * T3) % int(self.ecc_table['p'], base=16)
            Y3 = (T1 - T2) % int(self.ecc_table['p'], base=16)

            form = '%%0%dx' % self.para_len
            form = form * 3
            return form % (X3, Y3, Z3)

    def _convert_jacb_to_nor(self, Point: str) -> Optional[str]:
        len_2 = 2 * self.para_len
        x = int(Point[0:self.para_len], 16)
        y = int(Point[self.para_len:len_2], 16)
        z = int(Point[len_2:], 16)
        z_inv = pow(
            z, int(self.ecc_table['p'], base=16) - 2, int(self.ecc_table['p'], base=16))
        z_invSquar = (z_inv * z_inv) % int(self.ecc_table['p'], base=16)
        z_invQube = (z_invSquar * z_inv) % int(self.ecc_table['p'], base=16)
        x_new = (x * z_invSquar) % int(self.ecc_table['p'], base=16)
        y_new = (y * z_invQube) % int(self.ecc_table['p'], base=16)
        z_new = (z * z_inv) % int(self.ecc_table['p'], base=16)
        if z_new == 1:
            form = '%%0%dx' % self.para_len
            form = form * 2
            return form % (x_new, y_new)
        else:
            return None

    def verify(self, Sign: str, data: bytes) -> int:
        # 验签函数，sign签名r||s，E消息hash，public_key公钥
        # GMSSLX: Fix #5 - Parse signature properly and validate ranges
        if self.asn1:
            unhex_sign = unhexlify(Sign.encode())
            seq_der = DerSequence()
            origin_sign = seq_der.decode(unhex_sign)
            if len(origin_sign) < 2 or origin_sign[0] is None or origin_sign[1] is None:
                return 0
            r = int(cast(int, origin_sign[0]))
            s = int(cast(int, origin_sign[1]))
        else:
            r = int(Sign[0:self.para_len], 16)
            s = int(Sign[self.para_len:2*self.para_len], 16)
        
        # GMSSLX: Fix #5 - Validate signature components
        n = int(self.ecc_table['n'], base=16)
        if r <= 0 or r >= n or s <= 0 or s >= n:
            return 0
        
        e = int(data.hex(), 16)
        t = (r + s) % n
        if t == 0:
            return 0

        P1 = self._kg(s, self.ecc_table['g'])
        P2 = self._kg(t, self.public_key)
        # Validate P1 and P2 are not None before proceeding
        if P1 is None or P2 is None:
            return 0
        
        if P1 == P2:
            P1_extended = '%s%s' % (P1, 1)
            P1_doubled = self._double_point(P1_extended)
            if P1_doubled is None:
                return 0
            # GMSSLX: Fix #4 - Convert from Jacobian to affine coordinates after doubling
            P1 = self._convert_jacb_to_nor(P1_doubled)
        else:
            P1_extended = '%s%s' % (P1, 1)
            P1 = self._add_point(P1_extended, P2)
            if P1 is not None:
                P1 = self._convert_jacb_to_nor(P1)
        
        if P1 is None:
            return 0

        x = int(P1[0:self.para_len], 16)
        return 1 if r == ((e + x) % n) else 0

    def sign(self, data: bytes, K: str) -> Optional[str]:
        """
        签名函数, data消息的hash，private_key私钥，K随机数，均为16进制字符串
        GMSSLX: Fix #5 - Validate inputs and #6 - Retry on special cases
        :param self: 
        :param data: data消息的hash
        :param K: K随机数
        :return: 
        """
        E = data.hex()  # 消息转化为16进制字符串
        e = int(E, 16)

        d = int(self.private_key, 16)
        k = int(K, 16)
        
        n = int(self.ecc_table['n'], base=16)
        
        # GMSSLX: Fix #5 - Validate private key and random
        if d <= 0 or d >= n or k <= 0 or k >= n:
            return None

        P1 = self._kg(k, self.ecc_table['g'])
        
        # GMSSLX: Fix #5 - Check if point is at infinity
        if P1 is None:
            return None

        x = int(P1[0:self.para_len], 16)
        R = ((e + x) % n)
        if R == 0 or R + k == n:
            # GMSSLX: Fix #6 - Signal retry needed instead of returning None silently
            return None
        d_1 = pow(
            d+1, n - 2, n)
        S = (d_1*(k + R) - R) % n
        if S == 0:
            # GMSSLX: Fix #6 - Signal retry needed instead of returning None silently
            return None
        elif self.asn1:
            return DerSequence([DerInteger(R), DerInteger(S)]).encode().hex()
        else:
            return '%064x%064x' % (R, S)

    def encrypt(self, data: bytes) -> bytes:
        # 加密函数，data消息(bytes)
        # GMSSLX: Fix #6 - Add retry mechanism for encryption
        msg = data.hex()  # 消息转化为16进制字符串
        
        if len(msg) == 0:
            raise ValueError("Message cannot be empty")
        
        max_retries = 100
        for _ in range(max_retries):
            k = func.random_hex(self.para_len)
            C1 = self._kg(int(k, 16), self.ecc_table['g'])
            
            if C1 is None:
                continue
            
            xy = self._kg(int(k, 16), self.public_key)
            if xy is None:
                continue
            
            x2 = xy[0:self.para_len]
            y2 = xy[self.para_len:2*self.para_len]
            ml = len(msg)
            t = sm3.sm3_kdf(bytes.fromhex(xy), ml//2)
            if int(t, 16) == 0:
                continue
            else:
                form = '%%0%dx' % ml
                C2 = form % (int(msg, 16) ^ int(t, 16))
                # GMSSLX: Fix - sm3_hash now accepts bytes directly
                C3 = sm3.sm3_hash(bytes.fromhex('%s%s%s' % (x2, msg, y2)))
                if self.mode:
                    return bytes.fromhex('%s%s%s' % (C1, C3, C2))
                else:
                    return bytes.fromhex('%s%s%s' % (C1, C2, C3))
        
        raise RuntimeError("Encryption failed after %d retries" % max_retries)

    def decrypt(self, data: bytes) -> Optional[bytes]:
        # 解密函数，data密文（bytes）
        # GMSSLX: Fix #1 - Verify ciphertext integrity using C3 hash
        data_hex = data.hex()
        len_2 = 2 * self.para_len
        len_3 = len_2 + 64
        C1 = data_hex[0:len_2]

        if self.mode:
            C3 = data_hex[len_2:len_3]
            C2 = data_hex[len_3:]
        else:
            C2 = data_hex[len_2:-64]
            C3 = data_hex[-64:]

        xy = self._kg(int(self.private_key, 16), C1)
        
        # GMSSLX: Fix #5 - Check if point is at infinity
        if xy is None:
            return None
        
        x2 = xy[0:self.para_len]
        y2 = xy[self.para_len:len_2]
        cl = len(C2)
        t = sm3.sm3_kdf(bytes.fromhex(xy), cl//2)
        if int(t, 16) == 0:
            return None
        else:
            form = '%%0%dx' % cl
            M = form % (int(C2, 16) ^ int(t, 16))
            # GMSSLX: Fix #1 - Verify integrity: compute hash and compare with C3
            # Now sm3_hash accepts bytes directly
            u = sm3.sm3_hash(bytes.fromhex('%s%s%s' % (x2, M, y2)))
            # Verify that computed hash matches C3
            if u != C3:
                return None
            return bytes.fromhex(M)

    def _sm3_z(self, data: bytes, user_id: str = '31323334353637383132333435363738') -> str:
        """
        SM3WITHSM2 签名规则:  SM2.sign(SM3(Z+MSG)，PrivateKey)
        其中: z = Hash256(Len(ID) + ID + a + b + xG + yG + xA + yA)
        
        GMSSLX: Fix #7 - Allow custom user_id parameter for interoperability
        
        Args:
            data: Message data (bytes)
            user_id: User identity in hex string (default: '31323334353637383132333435363738' per GB/T 32918.2-2016)
                    Default value is ASCII hex for "1234567812345678"
        
        Note:
            Length L (bit length of ID) is calculated internally as len(user_id) * 4 bits
            since each hex character represents 4 bits.
        """
        # GMSSLX: Fix #7 - Use default user_id per GB/T 32918.2-2016 standard
        # Calculate length in bits: len(user_id) hex chars * 4 bits per char
        id_bit_length = len(user_id) * 4
        
        # Convert bit length to 2-byte big-endian hex string (16-bit length field)
        # Length is encoded as: high_byte || low_byte
        length_hex = '%04x' % id_bit_length
        
        # Construct Z = H(entl || ID || a || b || xG || yG || xA || yA)
        z = length_hex + user_id + \
            self.ecc_table['a'] + self.ecc_table['b'] + self.ecc_table['g'] + \
            self.public_key
        # Convert hex string to bytes
        z_bytes = bytes.fromhex(z)
        # GMSSLX: Now sm3_hash accepts bytes directly
        Za = sm3.sm3_hash(z_bytes)
        
        # Concatenate Za (hex string) and data hash, then hash the result
        e = sm3.sm3_hash(bytes.fromhex(Za + data.hex()))
        return e

    def sign_with_sm3(self, data: bytes, random_hex_str: Optional[str] = None, user_id: str = '31323334353637383132333435363738') -> Optional[str]:
        # GMSSLX: Fix #6 - Add retry mechanism for signature generation
        sign_data = binascii.a2b_hex(self._sm3_z(data, user_id).encode('utf-8'))
        
        max_retries = 100
        for _ in range(max_retries):
            if random_hex_str is None:
                random_value = func.random_hex(self.para_len)
            else:
                random_value = random_hex_str
            
            sign = self.sign(sign_data, random_value)
            if sign is not None:
                return sign
            
            # GMSSLX: Fix #6 - Only retry if we're not using externally provided random
            if random_hex_str is not None:
                return None
        
        raise RuntimeError("Sign with SM3 failed after %d retries" % max_retries)

    def verify_with_sm3(self, sign: str, data: bytes, user_id: str = '31323334353637383132333435363738') -> int:
        # GMSSLX: Fix #7 - Support custom user_id parameter
        sign_data = binascii.a2b_hex(self._sm3_z(data, user_id).encode('utf-8'))
        return self.verify(sign, sign_data)
