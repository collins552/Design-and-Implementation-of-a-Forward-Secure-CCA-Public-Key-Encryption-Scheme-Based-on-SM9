from ctypes import *
import ctypes
import hmac
import secrets
import random
import logging
import math
import re
import os
import hashlib
from fs_tree import TreeNode, FS_KeyStack, T2PV


def str_to_hex_list(text):
    strWithOutSpace = text.replace(" ", "")
    strWithOutSpace = strWithOutSpace.replace("\n", "")
    pattern = "[^a-fA-F0-9]"
    if len(re.findall(pattern, strWithOutSpace)) != 0:
        return None
    length = len(strWithOutSpace)
    if not (length % 2 == 0):
        return None
    length = int(length / 2)
    hexList = []
    try:
        for i in range(length):
            temp = strWithOutSpace[i * 2:i * 2 + 2]
            hexList.append(int(temp, 16))
        return hexList
    except:
        return None


class CBigInt_Tag(Structure):
    _fields_ = [('m_nLength', c_uint),
                ('m_ulValue', c_ulong * 32)]


class SM9Params(Structure):
    _fields_ = [('t', CBigInt_Tag),
                ('q', CBigInt_Tag),
                ('n', CBigInt_Tag),
                ('tr', CBigInt_Tag),
                ('ord', CBigInt_Tag),
                ('exp_6t_5', CBigInt_Tag),
                ('exp_6t_2_1', CBigInt_Tag),
                ('q_1_12', CBigInt_Tag),
                ('q12_1_12', CBigInt_Tag),
                ('exp_64', CBigInt_Tag),
                ('exp__8', CBigInt_Tag),
                ('exp__2', CBigInt_Tag),
                ('exp_4', CBigInt_Tag),
                ('ZERO', CBigInt_Tag),
                ('ONE', CBigInt_Tag),
                ]


class BNField2(Structure):
    _fields_ = [('re', CBigInt_Tag),
                ('im', CBigInt_Tag)]


class BNPoint2(Structure):
    _fields_ = [('x', BNField2),
                ('y', BNField2),
                ('z', BNField2)]


class BNPoint(Structure):
    _fields_ = [('x', CBigInt_Tag),
                ('y', CBigInt_Tag),
                ('z', CBigInt_Tag)]


class BNField4(Structure):
    _fields_ = [('re', BNField2),
                ('im', BNField2)]


class BNField12(Structure):
    _fields_ = [('re', BNField4),
                ('im', BNField4),
                ('sq', BNField4)]


class sm4_context(Structure):
    _fields_ = [('mode', c_int),
                ('sk', c_ulong * 32)]


def addzero(str_val):
    if len(str_val) == 8:
        return str_val
    add_zero_num = 8 - len(str_val)
    zero_str = ''
    for i in range(add_zero_num):
        zero_str = zero_str + '0'
    return zero_str + str_val


def addzero64(str_val):
    if len(str_val) == 64:
        return str_val
    add_zero_num = 64 - len(str_val)
    zero_str = ''
    for i in range(add_zero_num):
        zero_str = zero_str + '0'
    return zero_str + str_val


def CBigInt_Tag_str(CBigInt_Tag_obj):
    res = ''
    for i in range(CBigInt_Tag_obj.m_nLength):
        res = res + addzero(hex(CBigInt_Tag_obj.m_ulValue[CBigInt_Tag_obj.m_nLength - 1 - i])[2:])
    return res.upper()


def BNPoint_str(BnPoint):
    x = ''
    y = ''
    for i in range(BnPoint.x.m_nLength):
        x = x + addzero(hex(BnPoint.x.m_ulValue[BnPoint.x.m_nLength - 1 - i])[2:])
    for i in range(BnPoint.y.m_nLength):
        y = y + addzero(hex(BnPoint.y.m_ulValue[BnPoint.y.m_nLength - 1 - i])[2:])
    return x.upper() + '\n' + y.upper()


def BNPoint_byte(BnPoint):
    x = ''
    y = ''
    for i in range(BnPoint.x.m_nLength):
        x = x + addzero(hex(BnPoint.x.m_ulValue[BnPoint.x.m_nLength - 1 - i])[2:])
    for i in range(BnPoint.y.m_nLength):
        y = y + addzero(hex(BnPoint.y.m_ulValue[BnPoint.y.m_nLength - 1 - i])[2:])
    return x + y


def BNField2_str(BnField):
    x = ''
    y = ''
    for i in range(BnField.im.m_nLength):
        x = x + addzero(hex(BnField.im.m_ulValue[BnField.im.m_nLength - 1 - i])[2:])
    for i in range(BnField.re.m_nLength):
        y = y + addzero(hex(BnField.re.m_ulValue[BnField.re.m_nLength - 1 - i])[2:])
    return 'x:' + x.upper() + '\n' + 'y:' + y.upper()


def BNField2_byte(BnField):
    x = ''
    y = ''
    for i in range(BnField.im.m_nLength):
        x = x + addzero(hex(BnField.im.m_ulValue[BnField.im.m_nLength - 1 - i])[2:])
    for i in range(BnField.re.m_nLength):
        y = y + addzero(hex(BnField.re.m_ulValue[BnField.re.m_nLength - 1 - i])[2:])
    return x + y


def BNField4_byte(BnField4_obj):
    x = BNField2_byte(BnField4_obj.im)
    y = BNField2_byte(BnField4_obj.re)
    return x + y


def BNField12_byte(BnField12_obj):
    x = BNField4_byte(BnField12_obj.re)
    y = BNField4_byte(BnField12_obj.im)
    z = BNField4_byte(BnField12_obj.sq)
    return z + y + x


def BNPoint2_str(BNPoint2_obj):
    x_1 = ''
    x_2 = ''
    y_1 = ''
    y_2 = ''
    for i in range(BNPoint2_obj.x.re.m_nLength):
        x_1 = x_1 + addzero(hex(BNPoint2_obj.x.re.m_ulValue[BNPoint2_obj.x.re.m_nLength - 1 - i])[2:])

    for i in range(BNPoint2_obj.x.im.m_nLength):
        x_2 = x_2 + addzero(hex(BNPoint2_obj.x.im.m_ulValue[BNPoint2_obj.x.im.m_nLength - 1 - i])[2:])

    for i in range(BNPoint2_obj.y.re.m_nLength):
        y_1 = y_1 + addzero(hex(BNPoint2_obj.y.re.m_ulValue[BNPoint2_obj.y.re.m_nLength - 1 - i])[2:])

    for i in range(BNPoint2_obj.y.im.m_nLength):
        y_2 = y_2 + addzero(hex(BNPoint2_obj.y.im.m_ulValue[BNPoint2_obj.y.im.m_nLength - 1 - i])[2:])

    return x_2.upper() + '\n' + x_1.upper() + '\n' + y_2.upper() + '\n' + y_1.upper()

def BNPoint2_byte(BNPoint2_obj):
    """
    将 G2 点 BNPoint2 转成连续 hex 字符串。
    顺序必须和 BNPoint2_str / construct_BNPoint2 保持一致：
    x.im || x.re || y.im || y.re
    """
    x_re = addzero64(CBigInt_Tag_str(BNPoint2_obj.x.re))
    x_im = addzero64(CBigInt_Tag_str(BNPoint2_obj.x.im))
    y_re = addzero64(CBigInt_Tag_str(BNPoint2_obj.y.re))
    y_im = addzero64(CBigInt_Tag_str(BNPoint2_obj.y.im))

    return (x_im + x_re + y_im + y_re).upper()

G2_ZERO_HEX = "0" * 256

def BNPoint_hex(P):
    """
    G1 点序列化：x || y
    每个坐标固定 64 hex 字符，总长度 128。
    """
    x = addzero64(CBigInt_Tag_str(P.x))
    y = addzero64(CBigInt_Tag_str(P.y))
    return (x + y).upper()


def BNPoint2_hex(Q):
    """
    G2 点序列化：x.im || x.re || y.im || y.re
    每个坐标固定 64 hex 字符，总长度 256。
    注意：不要用它序列化 G2 零元。
    """
    x_re = addzero64(CBigInt_Tag_str(Q.x.re))
    x_im = addzero64(CBigInt_Tag_str(Q.x.im))
    y_re = addzero64(CBigInt_Tag_str(Q.y.re))
    y_im = addzero64(CBigInt_Tag_str(Q.y.im))

    return (x_im + x_re + y_im + y_re).upper()


G2_ZERO_HEX = "0" * 256


def SK_str(SK, k_len):
    res_str = ''
    for i in range(k_len):
        if len(hex(ord(SK[i]))[2:]) == 1:
            res_str = res_str + '0'
        res_str = res_str + hex(ord(SK[i]))[2:]
    return res_str.upper()


def Byte_str(byte_arr, len_byte):
    ret = ''
    for i in range(len_byte):
        if len(hex(ord(byte_arr[i]))[2:]) == 1:
            ret = ret + '0' + hex(ord(byte_arr[i]))[2:]
        else:
            ret = ret + hex(ord(byte_arr[i]))[2:]
    return ret


def construct_BNPoint(x_str, y_str):
    x = CBigInt_Tag()
    y = CBigInt_Tag()
    bn = BNPoint()
    dll.Get(byref(x), x_str.encode(), 16)
    dll.Get(byref(y), y_str.encode(), 16)
    dll.P_construct_xy(byref(bn), x, y)
    return bn


def construct_BNPoint2(a_str, b_str, c_str, d_str):
    bn_a = CBigInt_Tag()
    bn_b = CBigInt_Tag()
    bn_c = CBigInt_Tag()
    bn_d = CBigInt_Tag()
    bn_x = BNField2()
    bn_y = BNField2()
    bn = BNPoint2()

    dll.Get(byref(bn_a), a_str.encode(), 16)
    dll.Get(byref(bn_b), b_str.encode(), 16)
    dll.Get(byref(bn_c), c_str.encode(), 16)
    dll.Get(byref(bn_d), d_str.encode(), 16)

    dll.F2_construct(byref(bn_x), bn_b, bn_a)
    dll.F2_construct(byref(bn_y), bn_d, bn_c)
    dll.P2_construct_xy(byref(bn), bn_x, bn_y)
    return bn


def hexstr_char(hexstr):
    res_str = ''
    for i in range(int(len(hexstr) / 2)):
        res_str = res_str + chr(int(hexstr[2 * i:2 * i + 2], 16))
    return res_str


# 获取当前 sm9.py 所在的绝对路径
current_dir = os.path.dirname(os.path.abspath(__file__))

# 针对 Python 3.8+ 的安全机制，将当前目录添加到 DLL 搜索路径中
if hasattr(os, 'add_dll_directory'):
    os.add_dll_directory(current_dir)

# 拼接完整的绝对路径来加载
dll_path = os.path.join(current_dir, 'sm9.dll')
dll = CDLL(dll_path)


class CryptSM9_Encryption(object):

    def fs_kem_dem_encrypt(self, t: int, msg_hex: str):
        """
        FS-SM9-KEM+DEM 加密：
        1. FS-SM9 封装母密钥 K_master
        2. 切分为 K_enc 和 K_mac
        3. SM4-CTR 加密明文
        4. MAC 绑定 C1、C2、t、nonce、CM
        """
        msg_hex = msg_hex.replace(" ", "").replace("\n", "").upper()
        if len(msg_hex) % 2 != 0:
            raise ValueError("msg_hex 长度必须是偶数")

        msg_bytes = bytes.fromhex(msg_hex)

        # 48 字节母密钥：16 字节 SM4 key + 32 字节 MAC key
        K_master, Cfs = self.fs_encapsulate(t=t, L=48)

        K_enc = K_master[:32]  # 16 bytes = 32 hex
        K_mac = K_master[32:96]  # 32 bytes = 64 hex

        nonce_hex = secrets.token_hex(8).upper()

        CM = self.sm4_ctr_crypt(K_enc, msg_hex, nonce_hex)

        aad_hex = self.kem_dem_aad_hex(
            t=t,
            C1_hex=Cfs["C1"],
            C2_hex=Cfs["C2"],
            nonce_hex=nonce_hex,
            data_len=len(msg_bytes)
        )

        TAG = self.fs_mac(K_mac, aad_hex + CM)

        packet = {
            "scheme": "FS-SM9-KEM-DEM-v1",
            "t": t,
            "C1": Cfs["C1"],
            "C2": Cfs["C2"],
            "nonce": nonce_hex,
            "CM": CM,
            "TAG": TAG
        }

        return packet

    def fs_fo_encrypt(self, t: int, msg_hex: str):
        """
        FS-SM9-FO 加密：
        1. 随机生成 sigma
        2. s = H(sigma || M || t)
        3. 用确定性 s 调用 FS-SM9 封装
        4. 用 K 异或封装 sigma || M
        """
        msg_hex = msg_hex.replace(" ", "").replace("\n", "").upper()

        if len(msg_hex) % 2 != 0:
            raise ValueError("msg_hex 长度必须是偶数")

        sigma_hex = secrets.token_hex(32).upper()
        concat_hex = sigma_hex + msg_hex

        s = self.fs_fo_scalar(t, concat_hex)

        L = len(concat_hex) // 2

        K, Cfs = self.fs_encapsulate(t=t, L=L, s_fixed=s)

        CX = self.xor_hex(concat_hex, K)

        packet = {
            "scheme": "FS-SM9-FO-v1",
            "t": t,
            "C1": Cfs["C1"],
            "C2": Cfs["C2"],
            "C2_is_zero": Cfs["C2_is_zero"],
            "CX": CX
        }

        return packet

    def fs_fo_decrypt(self, packet):
        """
        FS-SM9-FO 解密：
        1. 先用当前时间段私钥解封装得到 K
        2. XOR 恢复 sigma || M
        3. 重算 s' = H(sigma || M || t)
        4. 用 s' 重新封装，得到 C1'、C2'
        5. 比较 C1'||C2' 是否等于原密文头部
        """
        t = int(packet["t"])

        C1_hex = packet["C1"].upper()
        C2_hex = packet["C2"].upper()
        CX = packet["CX"].upper()

        L = len(CX) // 2

        Cfs = {
            "t": t,
            "C1": C1_hex,
            "C2": C2_hex,
            "C2_is_zero": packet.get("C2_is_zero", C2_hex == G2_ZERO_HEX)
        }

        K = self.fs_decapsulate(t=t, C=Cfs, L=L)

        concat_hex = self.xor_hex(CX, K)

        if len(concat_hex) < 64:
            raise Exception("FO 解密失败：恢复出的 sigma 长度不足")

        sigma_prime = concat_hex[:64]
        msg_prime = concat_hex[64:]

        s_prime = self.fs_fo_scalar(t, sigma_prime + msg_prime)

        K_check, C_check = self.fs_encapsulate(t=t, L=L, s_fixed=s_prime)

        received_head = C1_hex + C2_hex
        recomputed_head = C_check["C1"] + C_check["C2"]

        if not self.same_hex(received_head, recomputed_head):
            raise Exception("【FS-SM9-FO 熔断】重算密文头部不一致，检测到密文篡改")

        return msg_prime

    def xor_hex(self, a_hex: str, b_hex: str) -> str:
        a_hex = a_hex.replace(" ", "").replace("\n", "").upper()
        b_hex = b_hex.replace(" ", "").replace("\n", "").upper()

        if len(a_hex) != len(b_hex):
            raise ValueError("xor_hex 要求两个 hex 字符串长度一致")

        a = bytes.fromhex(a_hex)
        b = bytes.fromhex(b_hex)

        return bytes(x ^ y for x, y in zip(a, b)).hex().upper()

    def fs_fo_scalar(self, t: int, concat_hex: str) -> int:
        """
        FO 中用 sigma || M || t 哈希生成确定性标量 s。
        这样解密端恢复 sigma 和 M 后，可以重算同一个 s。
        """
        concat_hex = concat_hex.replace(" ", "").replace("\n", "").upper()
        data = bytes.fromhex(concat_hex) + t.to_bytes(4, "big")

        s = int.from_bytes(hashlib.sha256(data).digest(), "big") % self.order

        if s == 0:
            s = 1

        return s

    def same_hex(self, a_hex: str, b_hex: str) -> bool:
        return hmac.compare_digest(a_hex.upper(), b_hex.upper())

    def fs_kem_dem_decrypt(self, packet):
        """
        FS-SM9-KEM+DEM 解密：
        1. 使用当前时间段私钥解封装 K_master
        2. 切分 K_enc / K_mac
        3. 先验 MAC
        4. MAC 通过后才 SM4-CTR 解密
        """
        t = int(packet["t"])

        C1_hex = packet["C1"].upper()
        C2_hex = packet["C2"].upper()
        nonce_hex = packet["nonce"].upper()
        CM = packet["CM"].upper()
        received_tag = packet["TAG"].upper()

        Cfs = {
            "t": t,
            "C1": C1_hex,
            "C2": C2_hex,
            "C2_is_zero": C2_hex == G2_ZERO_HEX
        }

        K_master = self.fs_decapsulate(t=t, C=Cfs, L=48)

        K_enc = K_master[:32]
        K_mac = K_master[32:96]

        cm_len = len(bytes.fromhex(CM))

        aad_hex = self.kem_dem_aad_hex(
            t=t,
            C1_hex=C1_hex,
            C2_hex=C2_hex,
            nonce_hex=nonce_hex,
            data_len=cm_len
        )

        local_tag = self.fs_mac(K_mac, aad_hex + CM)

        if not hmac.compare_digest(local_tag, received_tag):
            raise Exception("【KEM-DEM 熔断】MAC 校验失败：密文被篡改，拒绝解密")

        msg_hex = self.sm4_ctr_crypt(K_enc, CM, nonce_hex)

        return msg_hex

    def int_to_big(self, x):
        x = x % self.order
        b = CBigInt_Tag()
        dll.Get(byref(b), f"{x:064X}".encode(), 16)
        return b

    def rand_scalar(self):
        return secrets.randbelow(self.order - 1) + 1

    def g1_mul(self, P, k):
        out = BNPoint()
        dll.P_multiply(byref(out), P, self.int_to_big(k))
        dll.P_normorlize(byref(out), out)
        return out

    def g1_add(self, A, B):
        out = BNPoint()
        dll.P_add(byref(out), A, B)
        dll.P_normorlize(byref(out), out)
        return out

    def g2_mul(self, Q, k):
        out = BNPoint2()
        dll.P2_multiply(byref(out), Q, self.int_to_big(k))
        dll.P2_normorlize(byref(out), out)
        return out

    def g2_add(self, A, B):
        out = BNPoint2()
        dll.P2_add(byref(out), A, B)
        dll.P2_normorlize(byref(out), out)
        return out

    def g2_zero(self):
        return self.g2_mul(self.P2, 0)

    def pair(self, Q_in_G2, P_in_G1):
        out = BNField12()
        dll.Pairing_opt(byref(out), Q_in_G2, P_in_G1)
        return out

    def gt_exp(self, W, k):
        out = BNField12()
        dll.F12_exp(byref(out), W, self.int_to_big(k))
        return out

    def gt_div(self, A, B):
        inv_B = BNField12()
        out = BNField12()
        dll.F12_inverse(byref(inv_B), B)
        dll.F12_multiply(byref(out), A, inv_B)
        return out

    def H_value(self, label):
        if label in ('ε', 'eps', 'epsilon'):
            return self.h_eps_i
        if label == 'I0':
            return self.h_I0_i
        if label == 'I1':
            return self.h_I1_i
        raise ValueError(f"未知路径标签: {label}")

    def __init__(self, ke_str='01EDEE3778F441F8DEA3D9FA0ACC4E07EE36C93F9A08618AF4AD85CEDE1C22', id_str='Bob'):
        self.__ke_str = ke_str
        self.__id_str = id_str
        self.initParameters()

    def initParameters(self):
        a = CBigInt_Tag()
        b = CBigInt_Tag()
        c = CBigInt_Tag()
        d = CBigInt_Tag()
        e = CBigInt_Tag()
        f = CBigInt_Tag()
        b1 = BNField2()
        b2 = BNField2()

        self.ke = CBigInt_Tag()
        self.r = CBigInt_Tag()
        self.P2 = BNPoint2()
        self.deB = BNPoint2()
        self.P1 = BNPoint()
        self.P_pub_e = BNPoint()
        self.C1 = BNPoint()
        self.C2 = ''
        self.C3 = ''
        self.w = BNField12()
        self.ctx = sm4_context()

        self.BN = SM9Params()
        dll.SM9Params_init(byref(self.BN))

        # 群阶，用于 FS-SM9 中随机标量、模逆、模加等运算
        self.order = int(CBigInt_Tag_str(self.BN.n), 16)
        dll.Get(byref(a), b'93DE051D62BF718FF5ED0704487D01D6E1E4086909DC3280E8C4E4817C66DDDD', 16)
        dll.Get(byref(b), b'21FE8DDA4F21E607631065125C395BBC1C1C00CBFA6024350C464CD70A3EA616', 16)
        dll.Get(byref(c), b'85AEF3D078640C98597B6027B441A01FF1DD2C190F5E93C454806C11D8806141', 16)
        dll.Get(byref(d), b'3722755292130B08D2AAB97FD34EC120EE265948D19C17ABF9B7213BAF82D65B', 16)
        dll.Get(byref(e), b'17509B092E845C1266BA0D262CBEE6ED0736A96FA347C8BD856DC76B84EBEB96', 16)
        dll.Get(byref(f), b'A7CF28D519BE3DA65F3170153D278FF247EFBA98A71A08116215BBA5C999A7C7', 16)

        dll.P_construct_xy(byref(self.P1), a, b)
        dll.F2_construct(byref(b1), d, c)
        dll.F2_construct(byref(b2), f, e)
        dll.P2_construct_xy(byref(self.P2), b1, b2)

    def generate_key(self):
        try:
            dll.Get(byref(self.ke), self.__ke_str.encode(), 16)
            dll.P_multiply(byref(self.P_pub_e), self.P1, self.ke)
            dll.P_normorlize(byref(self.P_pub_e), self.P_pub_e)
            dll.PKC_Keygen(byref(self.deB), self.ke, self.__id_str.encode(), self.P2)
            dll.P2_normorlize(byref(self.deB), self.deB)
            self.de_str = BNPoint2_str(self.deB)
            self.Ppub_str = BNPoint_str(self.P_pub_e)
            return BNPoint_str(self.P_pub_e), BNPoint2_str(self.deB)

        except Exception as e:
            logging.debug(e)

    def setup_forward_secure(self, T=None, max_depth=None):
        if max_depth is None:
            if T is None:
                raise ValueError("必须传入 T 或 max_depth")
            max_depth = math.ceil(math.log2(T))

        self.max_depth = max_depth
        self.T = T if T is not None else (1 << (max_depth + 1)) - 1
        self.sk_stack = FS_KeyStack()

        print(f"\n[FS-SM9] Setup 初始化，二叉树深度 l = {self.max_depth}, 时间段总数 T = {self.T}")

        # alpha, H(eps), H(I0), H(I1)
        self.alpha_i = self.rand_scalar()
        self.h_eps_i = self.rand_scalar()
        self.h_I0_i = self.rand_scalar()
        self.h_I1_i = self.rand_scalar()

        # R = alpha * P
        self.R = self.g1_mul(self.P1, self.alpha_i)

        # Q = P2
        self.Q = self.P2

        # A = e(R, Q)
        self.A = self.pair(self.Q, self.R)

        # Q1, Q2, ..., Q_l
        self.Q_list = []
        for _ in range(self.max_depth):
            qi = self.rand_scalar()
            self.Q_list.append(self.g2_mul(self.Q, qi))

        # 根节点私钥：
        # a0 = alpha / (alpha + H(eps)) * Q
        # a1 = r(alpha + H(eps))P
        # b_i = rQ_i
        r_i = self.rand_scalar()

        denom = (self.alpha_i + self.h_eps_i) % self.order
        inv_denom = pow(denom, -1, self.order)

        a0_scalar = (self.alpha_i * inv_denom) % self.order
        a0 = self.g2_mul(self.Q, a0_scalar)

        a1_scalar = (r_i * denom) % self.order
        a1 = self.g1_mul(self.P1, a1_scalar)

        b_list = [self.g2_mul(Qi, r_i) for Qi in self.Q_list]

        root_node = TreeNode([], (a0, a1, b_list))
        self.sk_stack.push(root_node)

        print("[FS-SM9] Setup 完成，sk_0 已入栈")

    def derive_child(self, node, edge_label):
        path = node.path_vector
        d = len(path)

        a0, a1, b_list = node.key

        if len(path) >= self.max_depth:
            raise ValueError("叶子节点不能继续派生")
        if not b_list:
            raise ValueError("b_list 为空，无法继续派生")

        h_child = self.H_value(edge_label)
        r_child = self.rand_scalar()

        # a0' = a0 + H(Ix)b_{d+1} + r * sum(H(path_i)Q_i) + rH(Ix)Q_{d+1}
        new_a0 = self.g2_add(a0, self.g2_mul(b_list[0], h_child))

        # path[0] 对应 x1，Q_list[0] 对应 Q1
        sum_q = None

        for i, edge in enumerate(path):
            h_i = self.H_value(edge)
            term = self.g2_mul(self.Q_list[i], h_i)
            sum_q = term if sum_q is None else self.g2_add(sum_q, term)

        # 加上当前子分支 H(Ix)Q_{d+1}
        child_term = self.g2_mul(self.Q_list[d], h_child)
        sum_q = child_term if sum_q is None else self.g2_add(sum_q, child_term)

        new_a0 = self.g2_add(new_a0, self.g2_mul(sum_q, r_child))

        # a1' = a1 + r(R + H(eps)P)
        base = self.g1_add(self.R, self.g1_mul(self.P1, self.h_eps_i))
        new_a1 = self.g1_add(a1, self.g1_mul(base, r_child))

        # b_{d+2}', ..., b_l'
        new_b_list = []
        for offset, old_b in enumerate(b_list[1:]):
            q_index = d + 1 + offset
            new_b = self.g2_add(old_b, self.g2_mul(self.Q_list[q_index], r_child))
            new_b_list.append(new_b)

        return TreeNode(path + [edge_label], (new_a0, new_a1, new_b_list))

    def update(self, current_t):
        current_node = self.sk_stack.pop()
        current_path = current_node.path_vector
        expected_path = T2PV(current_t, self.max_depth)

        if current_path != expected_path:
            raise ValueError(f"栈顶路径 {current_path} 与时间段 {current_t} 的路径 {expected_path} 不一致")

        print(f"\n[FS-SM9] Update: 正在从 t={current_t} 演进，当前路径={current_path}")

        if len(current_path) == self.max_depth:
            print("[FS-SM9] 当前节点是叶子节点，弹出后不再派生")
            return

        right_child = self.derive_child(current_node, 'I1')
        left_child = self.derive_child(current_node, 'I0')

        # 先压右，再压左，保证先序遍历下一个时间段是左孩子
        self.sk_stack.push(right_child)
        self.sk_stack.push(left_child)

        # 尽力清理旧节点
        try:
            a0, a1, b_list = current_node.key
            ctypes.memset(ctypes.addressof(a0), 0, ctypes.sizeof(a0))
            ctypes.memset(ctypes.addressof(a1), 0, ctypes.sizeof(a1))
            for b in b_list:
                ctypes.memset(ctypes.addressof(b), 0, ctypes.sizeof(b))
        except Exception as e:
            logging.debug(f"旧节点零化失败: {e}")

        print(f"[FS-SM9] Update 完成，已进入 t={current_t + 1}")
    def char_arr(self, length):
        T_char_arr = c_char * int(length)
        return T_char_arr()

    def bytes_to_cbuf(self, data: bytes):
        buf = self.char_arr(len(data))
        for i, b in enumerate(data):
            buf[i] = bytes([b])
        return buf

    def sm4_encrypt_block(self, key16: bytes, block16: bytes) -> bytes:
        """
        使用 DLL 的 SM4-ECB 加密单个 16 字节块。
        这里只把 ECB 当作底层块加密原语，不直接用 ECB 模式加密长明文。
        """
        if len(key16) != 16:
            raise ValueError("SM4 key 必须是 16 字节")
        if len(block16) != 16:
            raise ValueError("SM4 block 必须是 16 字节")

        ctx = sm4_context()
        key_buf = self.bytes_to_cbuf(key16)
        in_buf = self.bytes_to_cbuf(block16)
        out_buf = self.char_arr(16)

        dll.sm4_setkey_enc(byref(ctx), key_buf)
        dll.sm4_crypt_ecb(byref(ctx), 1, 16, byref(in_buf), byref(out_buf))

        return bytes(out_buf)

    def sm4_ctr_crypt(self, key_hex: str, data_hex: str, nonce_hex: str) -> str:
        """
        SM4-CTR 模式。
        加密和解密是同一个函数。
        counter_block = nonce(8字节) || counter(8字节)
        """
        key = bytes.fromhex(key_hex)
        data = bytes.fromhex(data_hex)
        nonce = bytes.fromhex(nonce_hex)

        if len(key) != 16:
            raise ValueError("K_enc 必须是 16 字节，即 32 个 hex 字符")
        if len(nonce) != 8:
            raise ValueError("nonce 必须是 8 字节，即 16 个 hex 字符")

        out = bytearray()
        counter = 0

        for offset in range(0, len(data), 16):
            chunk = data[offset:offset + 16]

            counter_block = nonce + counter.to_bytes(8, "big")
            keystream = self.sm4_encrypt_block(key, counter_block)

            out.extend(bytes(a ^ b for a, b in zip(chunk, keystream[:len(chunk)])))
            counter += 1

        return out.hex().upper()

    def fs_mac(self, key_hex: str, data_hex: str, out_len: int = 32) -> str:
        """
        使用 sm9.dll 中已有 MAC 函数生成认证标签。
        你原来的 Basic-SM9 代码里也用 dll.MAC 生成 C3，所以这里继续复用。
        """
        key = bytes.fromhex(key_hex)
        data = bytes.fromhex(data_hex)

        key_buf = self.bytes_to_cbuf(key)
        data_buf = self.bytes_to_cbuf(data)
        tag_buf = self.char_arr(out_len)

        dll.MAC(byref(tag_buf), byref(data_buf), len(data), byref(key_buf), len(key))

        return Byte_str(tag_buf, out_len).upper()

    def kem_dem_aad_hex(self, t: int, C1_hex: str, C2_hex: str, nonce_hex: str, data_len: int) -> str:
        """
        AAD：不加密但参与认证的数据。
        把 t、C1、C2、nonce、载荷长度都绑定进 MAC，防止攻击者替换头部或时间段。
        """
        return (
                t.to_bytes(4, "big").hex().upper()
                + C1_hex.upper()
                + C2_hex.upper()
                + nonce_hex.upper()
                + data_len.to_bytes(4, "big").hex().upper()
        )

    def fs_kdf(self, C1, C2, W, t, L):
        msg_hex = (
                BNPoint_byte(C1).upper()
                + BNPoint2_byte(C2).upper()
                + BNField12_byte(W).upper()
                + t.to_bytes(4, 'big').hex().upper()
                + L.to_bytes(4, 'big').hex().upper()
        )

        msg_bytes = bytes.fromhex(msg_hex)
        msg = self.char_arr(len(msg_bytes))
        for i, b in enumerate(msg_bytes):
            msg[i] = bytes([b])

        K = self.char_arr(L)
        dll.KDF(K, msg, len(msg_bytes), L * 8)
        return Byte_str(K, L).upper()

    def fs_kdf_hex(self, C1_hex, C2_hex, W, t, L):
        msg_hex = (
                C1_hex.upper()
                + C2_hex.upper()
                + BNField12_byte(W).upper()
                + t.to_bytes(4, 'big').hex().upper()
                + L.to_bytes(4, 'big').hex().upper()
        )

        msg_bytes = bytes.fromhex(msg_hex)
        msg = self.char_arr(len(msg_bytes))

        for i, b in enumerate(msg_bytes):
            msg[i] = bytes([b])

        K = self.char_arr(L)
        dll.KDF(K, msg, len(msg_bytes), L * 8)
        return Byte_str(K, L).upper()

    def fs_encapsulate(self, t, L=32, s_fixed=None):
        if t < 0 or t >= self.T:
            raise ValueError("时间段 t 超出范围")

        path = T2PV(t, self.max_depth)
        s = s_fixed if s_fixed is not None else self.rand_scalar()

        # C1 = s(R + H(eps)P)
        base = self.g1_add(self.R, self.g1_mul(self.P1, self.h_eps_i))
        C1 = self.g1_mul(base, s)
        C1_hex = BNPoint_hex(C1)

        # C2 = s * sum(H(x_i)Q_i)
        # t=0 根节点时 path 为空，C2 为 G2 零元
        if len(path) == 0:
            C2_hex = G2_ZERO_HEX
            C2_is_zero = True
        else:
            sum_q = None

            for i, edge in enumerate(path):
                h_i = self.H_value(edge)
                term = self.g2_mul(self.Q_list[i], h_i)
                sum_q = term if sum_q is None else self.g2_add(sum_q, term)

            C2 = self.g2_mul(sum_q, s)
            C2_hex = BNPoint2_hex(C2)
            C2_is_zero = False

        # W = A^s
        W = self.gt_exp(self.A, s)

        K = self.fs_kdf_hex(C1_hex, C2_hex, W, t, L)

        C = {
            "t": t,
            "C1": C1_hex,
            "C2": C2_hex,
            "C2_is_zero": C2_is_zero
        }

        return K, C

    def hex_to_g1(self, hexstr):
        return construct_BNPoint(hexstr[:64], hexstr[64:128])

    def hex_to_g2(self, hexstr):
        return construct_BNPoint2(
            hexstr[0:64],
            hexstr[64:128],
            hexstr[128:192],
            hexstr[192:256]
        )

    def fs_decapsulate(self, t, C, L=32):
        expected_path = T2PV(t, self.max_depth)

        node = self.sk_stack.get_top()
        if node.path_vector != expected_path:
            raise ValueError(
                f"当前私钥不是 t={t} 的私钥，栈顶路径={node.path_vector}, 期望路径={expected_path}"
            )

        a0, a1, _ = node.key

        C1_hex = C["C1"].upper()
        C2_hex = C["C2"].upper()

        C1 = self.hex_to_g1(C1_hex)

        C2_is_zero = C.get("C2_is_zero", C2_hex == G2_ZERO_HEX)

        # W' = e(C1, a0) / e(a1, C2)
        # DLL Pairing_opt 参数顺序是 G2, G1
        W1 = self.pair(a0, C1)

        if C2_is_zero:
            # t=0 根节点：C2=0，e(a1, C2)=1，所以 W'=W1
            W_prime = W1
        else:
            C2 = self.hex_to_g2(C2_hex)
            W2 = self.pair(C2, a1)
            W_prime = self.gt_div(W1, W2)

        K = self.fs_kdf_hex(C1_hex, C2_hex, W_prime, t, L)
        return K

    def encrypt(self, r_str='0000AAC0541779C8FC45E3E2CB25C12B5D2576B2129AE8BB5EE2CBE5EC9E785C',
                msg_bytes='4368696E 65736520 49424520 7374616E 64617264', mode='block'):
        try:
            a_b_c_d = self.de_str.split('\n')
            self.deB = construct_BNPoint2(a_b_c_d[0], a_b_c_d[1], a_b_c_d[2], a_b_c_d[3])
            x_y = self.Ppub_str.split('\n')
            self.P_pub_e = construct_BNPoint(x_y[0], x_y[1])

            if not dll.P2_isOnBNTCurve(self.deB):
                print('deB is not on the curve.\n')
                return None
            if not dll.P_isOnBNCurve(self.P_pub_e):
                print('P_pub_e is not on the curve.\n')
                return None

            msg_bytes_val = bytes(str_to_hex_list(msg_bytes))
            mLen = len(msg_bytes_val)

            dll.Get(byref(self.r), r_str.encode(), 16)
            K2_len = 256

            if mode == 'stream':
                K2_len = K2_len / 8
                klen = int((mLen + K2_len) * 8)
                K = self.char_arr(klen / 8)
                dll.PKC_kem(byref(K), byref(self.C1), self.__id_str.encode(), self.P1, self.P2, self.P_pub_e, int(klen),
                            self.r)
                K1 = self.char_arr(mLen)
                for i in range(mLen):
                    K1[i] = K[i]
                K2 = self.char_arr(K2_len)
                for i in range(int(K2_len)):
                    K2[i] = K[i + mLen]
                self.C2 = self.char_arr(mLen)
                dll.Bytes_XOR(byref(self.C2), byref(K1), msg_bytes_val, mLen)
                self.C3 = self.char_arr(32)
                dll.MAC(byref(self.C3), byref(self.C2), mLen, byref(K2), int(K2_len))
                return (BNPoint_byte(self.C1).upper() + Byte_str(self.C3, 32).upper() + Byte_str(self.C2, mLen).upper())

            elif mode == 'block':
                K1_len = 0x80
                klen = K1_len + K2_len
                K = self.char_arr(klen)
                dll.PKC_kem(byref(K), byref(self.C1), self.__id_str.encode(), self.P1, self.P2, self.P_pub_e, int(klen),
                            self.r)
                K1_len = int(K1_len / 8)
                K2_len = int(K2_len / 8)
                K1 = self.char_arr(K1_len)
                for i in range(K1_len):
                    K1[i] = K[i]
                K2 = self.char_arr(K2_len)
                for i in range(int(K2_len)):
                    K2[i] = K[i + K1_len]

                if mLen % 16 == 0:
                    block_size = int(mLen)
                else:
                    block_size = int((math.floor(mLen / 16) + 1) * 16)

                input_data = self.char_arr(block_size)
                for i in range(block_size):
                    if i < mLen:
                        input_data[i] = msg_bytes_val[i]
                    else:
                        input_data[i] = 0x0C
                self.C2 = self.char_arr(block_size)
                dll.sm4_setkey_enc(byref(self.ctx), K1)
                dll.sm4_crypt_ecb(byref(self.ctx), 1, block_size, byref(input_data), byref(self.C2))
                self.C3 = self.char_arr(32)
                dll.MAC(byref(self.C3), byref(self.C2), int(block_size), byref(K2), int(K2_len))
                return (BNPoint_byte(self.C1).upper() + Byte_str(self.C3, 32).upper() + Byte_str(self.C2,
                                                                                                 block_size).upper())

        except Exception as e:
            import traceback
            print("\n🚨 [致命错误] encrypt 内部发生崩溃，真实原因如下：")
            traceback.print_exc()
            logging.debug(e)
            raise e

    def encrypt_fo_pure(self, msg_hex):
        sigma_hex = secrets.token_hex(32).upper()
        concat_hex = sigma_hex + msg_hex
        concat_bytes = bytes.fromhex(concat_hex)
        s_hex = hashlib.sha256(concat_bytes).hexdigest().upper()
        cipher_hex = self.encrypt(r_str=s_hex, msg_bytes=concat_hex, mode='stream')
        return cipher_hex

    def __get_cipher(self, ciphertext, mode):
        if mode == 'stream':
            if len(ciphertext) <= 128 + 64:
                print('The length of Ciphertext should be more than 192.\n')
                return False
            C1 = ciphertext[:128]
            C3 = ciphertext[128:128 + 64]
            C2 = ciphertext[128 + 64:]
            C1_x = CBigInt_Tag()
            C1_y = CBigInt_Tag()
            dll.Get(byref(C1_x), C1[:64].encode(), 16)
            dll.Get(byref(C1_y), C1[64:128].encode(), 16)
            dll.P_construct_xy(byref(self.C1), C1_x, C1_y)
            self.C3 = self.char_arr(32)
            len_C2 = int((len(ciphertext) - 128 - 64) / 2)
            self.C2 = self.char_arr(len_C2)
            for i in range(32):
                self.C3[i] = int(C3[2 * i:2 * i + 2], 16)
            for i in range(len_C2):
                self.C2[i] = int(C2[2 * i:2 * i + 2], 16)
        else:
            if len(ciphertext) <= 128 + 64:
                print('The length of Ciphertext should be more than 192.\n')
                return False
            block_size = int((len(ciphertext) - 128 - 64) / 2)
            C1 = ciphertext[:128]
            C3 = ciphertext[128:128 + 64]
            C2 = ciphertext[128 + 64:]
            C1_x = CBigInt_Tag()
            C1_y = CBigInt_Tag()
            dll.Get(byref(C1_x), C1[:64].encode(), 16)
            dll.Get(byref(C1_y), C1[64:128].encode(), 16)
            dll.P_construct_xy(byref(self.C1), C1_x, C1_y)
            self.C3 = self.char_arr(32)
            self.C2 = self.char_arr(block_size)
            for i in range(32):
                self.C3[i] = int(C3[2 * i:2 * i + 2], 16)
            for i in range(block_size):
                self.C2[i] = int(C2[2 * i:2 * i + 2], 16)
        return True

    def decrypt(self,
                cipher='2445471164490618E1EE20528FF1D545B0F14C8BCAA44544F03DAB5DAC07D8FF42FFCA97D57CDDC05EA405F2E586FEB3A6930715532B8000759F13059ED59AC0BA672387BCD6DE5016A158A52BB2E7FC429197BCAB70B25AFEE37A2B9DB9F3671B5F5B0E951489682F3E64E1378CDD5DA9513B1C',
                mode='block'):
        try:
            if not self.__get_cipher(cipher, mode):
                return None

            a_b_c_d = self.de_str.split('\n')
            self.deB = construct_BNPoint2(a_b_c_d[0], a_b_c_d[1], a_b_c_d[2], a_b_c_d[3])
            x_y = self.Ppub_str.split('\n')
            self.P_pub_e = construct_BNPoint(x_y[0], x_y[1])

            if not dll.P2_isOnBNTCurve(self.deB):
                print('deB is not on the curve.\n')
                return None
            if not dll.P_isOnBNCurve(self.P_pub_e):
                print('P_pub_e is not on the curve.\n')
                return None

            dll.Pairing_opt(byref(self.w), self.deB, self.C1)
            msg_len = int((len(cipher) - 128 - 64) / 2)
            idLen = len(self.__id_str)

            len_msg = 64 + 384 + idLen
            msg = self.char_arr(len_msg)
            dll.PtoByte(byref(msg), self.C1)
            msg1 = self.char_arr(384)
            dll.F12toByte(byref(msg1), self.w)

            for i in range(384):
                msg[64 + i] = msg1[i]
            for i in range(idLen):
                msg[64 + 384 + i] = self.__id_str[i].encode()

            K2_len = 256

            if mode == 'stream':
                K2_len = K2_len / 8
                klen = int((msg_len + K2_len) * 8)
                K_ = self.char_arr(klen / 8)
                dll.KDF(K_, msg, len_msg, int(klen))

                K2_len = int(K2_len / 8)
                K1_ = self.char_arr(msg_len)
                for i in range(msg_len):
                    K1_[i] = K_[i]

                K2_ = self.char_arr(K2_len)
                for i in range(int(K2_len)):
                    K2_[i] = K_[i + msg_len]

                M_ = self.char_arr(msg_len)
                dll.Bytes_XOR(byref(M_), K1_, self.C2, msg_len)
                return Byte_str(M_, msg_len).upper()

            elif mode == 'block':
                K1_len = 0x80
                klen = K1_len + K2_len
                K_ = self.char_arr(klen / 8)
                dll.KDF(K_, msg, len_msg, int(klen))

                K1_len = int(K1_len / 8)
                K2_len = int(K2_len / 8)

                K1_ = self.char_arr(K1_len)
                for i in range(K1_len):
                    K1_[i] = K_[i]

                K2_ = self.char_arr(K2_len)
                for i in range(K2_len):
                    K2_[i] = K_[i + K1_len]

                block_size = len(self.C2)

                M_ = self.char_arr(block_size)
                dll.sm4_setkey_dec(byref(self.ctx), K1_)
                dll.sm4_crypt_ecb(byref(self.ctx), 0, block_size, byref(self.C2), M_)

                local_C3 = self.char_arr(32)
                dll.MAC(byref(local_C3), byref(self.C2), int(block_size), byref(K2_), int(K2_len))

                local_C3_hex = Byte_str(local_C3, 32).upper()
                received_C3_hex = Byte_str(self.C3, 32).upper()

                if local_C3_hex != received_C3_hex:
                    raise Exception("【安全熔断】检测到 CCA 自适应试探攻击！密文或密文结构遭到篡改，拒绝泄露内部明文！")

                return Byte_str(M_, msg_len).upper()
        except Exception as e:
            logging.debug(e)
            raise e

    def decrypt_fo_pure(self, cipher_hex):
        recovered_concat = self.decrypt(cipher=cipher_hex, mode='stream')
        if not recovered_concat:
            raise Exception("基础解密失败")

        sigma_prime = recovered_concat[:64]
        m_prime = recovered_concat[64:]

        concat_bytes = bytes.fromhex(sigma_prime + m_prime)
        s_double_prime = hashlib.sha256(concat_bytes).hexdigest().upper()

        s_tag = CBigInt_Tag()
        dll.Get(byref(s_tag), s_double_prime.encode(), 16)

        msg_len = len(concat_bytes)
        klen = int((msg_len + 256 / 8) * 8)
        K_dummy = self.char_arr(klen / 8)
        C1_dp = BNPoint()

        dll.PKC_kem(byref(K_dummy), byref(C1_dp), self.__id_str.encode(), self.P1, self.P2, self.P_pub_e, int(klen),
                    s_tag)

        C1_dp_hex = BNPoint_byte(C1_dp).upper()
        C1_original = cipher_hex[:128]

        if C1_dp_hex != C1_original:
            raise Exception("【FO 熔断拦截】重计算 C1'' 与原 C1 不匹配，检测到密文篡改试探！")

        return m_prime


class CryptSM9_Signature(object):
    def __init__(self, ks_str='0130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4', id_str='Alice'):
        self.__ks_str = ks_str
        self.__id_str = id_str
        self.initParameters()

    def initParameters(self):
        a = CBigInt_Tag()
        b = CBigInt_Tag()
        c = CBigInt_Tag()
        d = CBigInt_Tag()
        e = CBigInt_Tag()
        f = CBigInt_Tag()
        self.ks = CBigInt_Tag()
        self.h = CBigInt_Tag()
        self.h2 = CBigInt_Tag()
        self.r = CBigInt_Tag()
        b1 = BNField2()
        b2 = BNField2()
        self.P2 = BNPoint2()
        self.P_pub_s = BNPoint2()
        self.P1 = BNPoint()
        self.dsA = BNPoint()
        self.S = BNPoint()

        BN = SM9Params()
        dll.SM9Params_init(byref(BN))
        dll.Get(byref(a), b'93DE051D62BF718FF5ED0704487D01D6E1E4086909DC3280E8C4E4817C66DDDD', 16)
        dll.Get(byref(b), b'21FE8DDA4F21E607631065125C395BBC1C1C00CBFA6024350C464CD70A3EA616', 16)
        dll.Get(byref(c), b'85AEF3D078640C98597B6027B441A01FF1DD2C190F5E93C454806C11D8806141', 16)
        dll.Get(byref(d), b'3722755292130B08D2AAB97FD34EC120EE265948D19C17ABF9B7213BAF82D65B', 16)
        dll.Get(byref(e), b'17509B092E845C1266BA0D262CBEE6ED0736A96FA347C8BD856DC76B84EBEB96', 16)
        dll.Get(byref(f), b'A7CF28D519BE3DA65F3170153D278FF247EFBA98A71A08116215BBA5C999A7C7', 16)
        dll.P_construct_xy(byref(self.P1), a, b)
        dll.F2_construct(byref(b1), d, c)
        dll.F2_construct(byref(b2), f, e)
        dll.P2_construct_xy(byref(self.P2), b1, b2)

    def generate_key(self):
        try:
            dll.Get(byref(self.ks), self.__ks_str.encode(), 16)
            dll.P2_multiply(byref(self.P_pub_s), self.P2, self.ks)
            dll.P2_normorlize(byref(self.P_pub_s), self.P_pub_s)
            dll.DSA_Keygen(byref(self.dsA), self.ks, self.__id_str.encode(), self.P1)
            dll.P_normorlize(byref(self.dsA), self.dsA)
            self.Pub_str = BNPoint2_str(self.P_pub_s)
            self.dsA_str = BNPoint_str(self.dsA)
            return BNPoint2_str(self.P_pub_s), BNPoint_str(self.dsA)
        except Exception as e:
            logging.debug(e)

    def sign(self, msg_bytes="4368696E65736520494253207374616E64617264",
             r_str="033C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE"):
        try:
            Pub_str_list = self.Pub_str.split('\n')
            dsA_str_list = self.dsA_str.split('\n')
            self.dsA = construct_BNPoint(dsA_str_list[0], dsA_str_list[1])
            self.P_pub_s = construct_BNPoint2(Pub_str_list[0], Pub_str_list[1], Pub_str_list[2], Pub_str_list[3])
            if not dll.P2_isOnBNTCurve(self.P_pub_s):
                print('Ppub is not on the curve.\n')
                return
            if not dll.P_isOnBNCurve(self.dsA):
                print('ds is not on the curve.\n')
                return
            dll.Get(byref(self.r), r_str.encode(), 16)
            msg_bytes = bytes(str_to_hex_list(msg_bytes))
            dll.DSA_Sign(byref(self.h), byref(self.S), msg_bytes, self.P1, self.P_pub_s, self.dsA, self.r)
            return CBigInt_Tag_str(self.h), BNPoint_str(self.S)
        except Exception as e:
            logging.debug(e)

    def verify(self, msg_bytes='4368696E65736520494253207374616E64617264',
               h_str='823C4B21E4BD2DFE1ED92C606653E996668563152FC33F55D7BFBB9BD9705ADB',
               S_str='73BF96923CE58B6AD0E13E9643A406D8EB98417C50EF1B29CEF9ADB48B6D598C\n856712F1C2E0968AB7769F42A99586AED139D5B8B3E15891827CC2ACED9BAA05'):
        try:
            Pub_str_list = self.Pub_str.split('\n')
            self.P_pub_s = construct_BNPoint2(Pub_str_list[0], Pub_str_list[1], Pub_str_list[2], Pub_str_list[3])
            if not dll.P2_isOnBNTCurve(self.P_pub_s):
                print('Ppub is not on the curve.\n')
                return
            dll.Get(byref(self.h), h_str.encode(), 16)
            S_str_list = S_str.split('\n')
            self.S = construct_BNPoint(S_str_list[0], S_str_list[1])
            msg_bytes = bytes(str_to_hex_list(msg_bytes))
            res = dll.DSA_Verify(byref(self.h2), self.h, self.S, msg_bytes, self.__id_str.encode(), self.P1, self.P2,
                                 self.P_pub_s)
            return res
        except Exception as e:
            logging.debug(e)


if __name__ == '__main__':
    sm9_enc = CryptSM9_Encryption()
    Ppub, de = sm9_enc.generate_key()

    cipher = sm9_enc.encrypt(mode='block', msg_bytes='4368696E 65736520 49424520 7374616E 64617264')
    print("Cipher:", cipher)

    plaintext = sm9_enc.decrypt(cipher=cipher, mode='block')
    print("Plaintext:", plaintext)

    sm9_sig = CryptSM9_Signature()
    Ppub, ds = sm9_sig.generate_key()
    print('Ppub', Ppub)
    print('ds', ds)

    h, S = sm9_sig.sign()
    print('h', h)
    print('S', S)

    res = sm9_sig.verify()
    print("Verify Result:", res)

