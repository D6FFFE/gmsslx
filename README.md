GMSSLX
========
GMSSLX 是基于 GmSSL 的 Python 加密包，支持 SM2/SM3/SM4 等国密算法。本项目采用 MIT 许可证，详见 [License](License)。

## 项目背景

`gmsslx` 基于原项目 `gmssl 3.2.2` 继续维护。根据截至 **2026-12-03** 的公开记录，原项目 PyPI 最新发布仍为 `3.2.2`（2022-06-21 发布）；GitHub 最近可见提交日期为 2024-12-08。原项目长期没有新的 PyPI 版本发布，GitHub 代码也已有近两年未更新，因此本项目在继承其 SM2/SM3/SM4 实现的基础上，继续修复问题并完善输入校验。

- 原项目 GitHub：[duanhongyi/gmssl](https://github.com/duanhongyi/gmssl)（现跳转至 [py-gmssl/py-gmssl](https://github.com/py-gmssl/py-gmssl)）
- 原项目 PyPI：[gmssl](https://pypi.org/project/gmssl/)

## 主要更新

- **SM2 完整性与输入校验**：解密时校验密文摘要；检查签名和椭圆曲线点相关输入，降低无效或被篡改数据被接受的风险。
- **安全随机数**：使用 `secrets` 生成密码学随机数，并为加密和签名添加特殊情况重试处理。
- **SM2 互操作性**：支持配置 SM2-with-SM3 用户标识 `user_id`，并修正公钥前缀处理。
- **统一字节输入**：SM2、SM3、SM4 接口使用 `bytes` 处理数据，并补充输入类型、长度及填充校验。
- **SM4 与工具函数健壮性**：增加密钥、IV、模式和填充数据校验，避免长度不一致时静默截断或接受无效填充。
- **可维护性**：整理实现并补充类型注解；当前发行版本为 `3.2.2.post1`。

### 安装

```shell
pip install gmsslx
```

### SM2算法
RSA算法的危机在于其存在亚指数算法，对ECC算法而言一般没有亚指数攻击算法
SM2椭圆曲线公钥密码算法：我国自主知识产权的商用密码算法，是ECC（Elliptic Curve Cryptosystem）算法的一种，基于椭圆曲线离散对数问题，计算复杂度是指数级，求解难度较大，同等安全程度要求下，椭圆曲线密码较其他公钥算法所需密钥长度小很多。

gmsslx是包含国密SM2算法的Python实现， 提供了 `encrypt`、 `decrypt`等函数用于加密解密， 用法如下：

#### 1. 初始化`CryptSM2`

```python
import base64
import binascii
from gmsslx import sm2, func
#16进制的公钥和私钥
private_key = '00B9AB0B828FF68872F21A837FC303668428DEA11DCD1B24429D0C99E24EED83D5'
public_key = 'B9C9A6E04E9C91F7BA880429273747D7EF5DDEB0BB2FF6317EB00BEF331A83081A6994B8993F3F5D6EADDDB81872266C87C018FB4162F5AF347B483E24620207'
sm2_crypt = sm2.CryptSM2(
    public_key=public_key, private_key=private_key)
# 对接java 时验签失败可以使用
sm2_crypt = sm2.CryptSM2(
    public_key=public_key, private_key=private_key, asn1=True)
```

#### 2. `encrypt`和`decrypt`

```python
#数据和加密后数据为bytes类型
data = b"111"
enc_data = sm2_crypt.encrypt(data)
dec_data =sm2_crypt.decrypt(enc_data)
assert dec_data == data
```

#### 3. `sign`和`verify`
```python
data = b"111" # bytes类型
random_hex_str = func.random_hex(sm2_crypt.para_len)
sign = sm2_crypt.sign(data, random_hex_str) #  16进制
assert sm2_crypt.verify(sign, data) #  16进制
```

#### 4. `sign_with_sm3`和`verify_with_sm3`

```python
data = b"111" # bytes类型
sign = sm2_crypt.sign_with_sm3(data) #  16进制
assert sm2_crypt.verify_with_sm3(sign, data) #  16进制
```


### SM4算法

国密SM4(无线局域网SMS4)算法， 一个分组算法， 分组长度为128bit， 密钥长度为128bit，
算法具体内容参照[SM4算法](https://drive.google.com/file/d/0B0o25hRlUdXcbzdjT0hrYkkwUjg/view?usp=sharing)。

gmsslx是包含国密SM4算法的Python实现， 提供了 `encrypt_ecb`、 `decrypt_ecb`、 `encrypt_cbc`、
`decrypt_cbc`等函数用于加密解密， 用法如下：

#### 1. 初始化`CryptSM4`

```python
from gmsslx.sm4 import CryptSM4, SM4_ENCRYPT, SM4_DECRYPT

key = b'3l5butlj26hvv313'
value = b'111' #  bytes类型
iv = b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' #  bytes类型
crypt_sm4 = CryptSM4(padding_mode=3)    # 默认使用 PKCS#7
```

通过 `padding_mode` 选择填充方式；加密和解密必须使用相同的模式：

- `0` / `NoPadding`：不填充，输入长度必须为 16 字节的倍数。
- `2` / `ISO9797M2`：ISO/IEC 7816-4 填充，先填充 `80`，再填充 `00`。
- `3` / `PKCS7`：填充字节数为 `n` 时填充 `n` 个值为 `n` 的字节，默认模式。
- `4` / `PBOC`：与 `ISO9797M2` 相同，包括整分组时追加完整填充分组。
- `5` / `ISO10126`：填充随机字节，最后一个字节记录填充长度。
- `6` / `ANSI_X923`：填充 `00`，最后一个字节记录填充长度。

除 NoPadding 外，明文为空或恰好为整分组时都会填充一整个分组。
`1`（ZERO）不支持；PKCS#5 固定用于 8 字节分组，不适用于 SM4 的 16 字节分组。
也可以直接调用 `gmsslx.func.padding(data, block=16, padding_mode=3)` 和
`gmsslx.func.unpadding(data, block=16, padding_mode=3)`；两者默认使用 PKCS#7。

#### 2. `encrypt_ecb`和`decrypt_ecb`

```python

crypt_sm4.set_key(key, SM4_ENCRYPT)
encrypt_value = crypt_sm4.crypt_ecb(value) #  bytes类型
crypt_sm4.set_key(key, SM4_DECRYPT)
decrypt_value = crypt_sm4.crypt_ecb(encrypt_value) #  bytes类型
assert value == decrypt_value

```


#### 3. `encrypt_cbc`和`decrypt_cbc`

```python

crypt_sm4.set_key(key, SM4_ENCRYPT)
encrypt_value = crypt_sm4.crypt_cbc(iv , value) #  bytes类型
crypt_sm4.set_key(key, SM4_DECRYPT)
decrypt_value = crypt_sm4.crypt_cbc(iv , encrypt_value) #  bytes类型
assert value == decrypt_value

```
