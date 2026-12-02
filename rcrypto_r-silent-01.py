import ctypes
import hmac
import secrets
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VER = 2
TAG = b"RCrypto::r-silent-01"

PAD = 64
MIN_PAD = 16
MAX_SKIP = 64
CACHE_MAX = 256
MAX_MSG = 64 * 1024 * 1024
MAX_CHAIN = (1 << 32) - 1
ZERO = b"\x00" * 32

RAW, RAWF = serialization.Encoding.Raw, serialization.PublicFormat.Raw

HDR_FMT = "!B32sII"
HDR_LEN = struct.calcsize(HDR_FMT)
ENC_HDR_LEN = 12 + HDR_LEN + 16
KEM_PUB = 1184
KEM_CT = 1088
HELLO_LEN = 32 + KEM_PUB + 64
RESP_LEN = KEM_CT + 32 + 64

C2S, S2C = b"c2s", b"s2c"

START = 0x80
MAX_CHAN = 127
DEFAULT_BUDGET = 896
MAX_RX_BUF = 16 * 1024 * 1024


class SilentError(Exception):
    pass


def wipe(buf):
    if isinstance(buf, bytearray) and buf:
        ctypes.memset(ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf)), 0, len(buf))


def _check_secret(buf, msg="слабый или пустой ключ"):
    if not isinstance(buf, (bytes, bytearray)) or len(buf) != 32:
        raise ValueError("нужно ровно 32 байта")
    raw = bytes(buf)
    if hmac.compare_digest(raw, ZERO) or len(set(raw)) < 8:
        raise ValueError(msg)


def kdf(ikm, info, n=32, salt=TAG):
    return HKDF(hashes.SHA256(), n, salt=salt, info=info).derive(ikm)


def kdf_rk(rk, dh_out):
    out = kdf(dh_out, b"rk", 96, salt=rk)
    return out[:32], out[32:64], out[64:]


def kdf_ck(ck):
    out = kdf(b"step", b"ck", 128, salt=ck)
    return out[:32], out[32:64], out[64:96], out[96:108], out[108:120]


def _xpub(raw):
    return x25519.X25519PublicKey.from_public_bytes(raw)


def _raw(key):
    return key.public_key().public_bytes(RAW, RAWF)


class Identity:
    def __init__(self, priv=None):
        self._sk = priv or ed25519.Ed25519PrivateKey.generate()
        self.pub = _raw(self._sk)

    @classmethod
    def from_seed(cls, seed):
        _check_secret(seed, "слабый seed")
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(bytes(seed)))

    def seed(self):
        return self._sk.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())

    def sign(self, data):
        return self._sk.sign(data)

    @staticmethod
    def check(pub, sig, data):
        if not isinstance(pub, bytes) or len(pub) != 32 or not isinstance(sig, bytes) or len(sig) != 64:
            return False
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, data)
            return True
        except (InvalidSignature, ValueError):
            return False


class Handshake:
    def __init__(self, me, peer_pub, is_server=False):
        if not isinstance(me, Identity):
            raise ValueError("нужна Identity")
        if not isinstance(peer_pub, bytes) or len(peer_pub) != 32:
            raise ValueError("паблик собеседника — 32 байта")
        if hmac.compare_digest(me.pub, peer_pub):
            raise ValueError("сам с собой не общаемся")
        self._me, self._peer, self._srv = me, peer_pub, is_server
        self._x = x25519.X25519PrivateKey.generate()
        self._kem = mlkem.MLKEM768PrivateKey.generate()
        self._hello_done = self._done = False

    def hello(self):
        if self._srv or self._done or self._hello_done:
            raise SilentError("state error")
        sig = self._me.sign(TAG + b":c:" + _raw(self._x) + _raw(self._kem) + self._peer)
        self._hello_done = True
        return _raw(self._x) + _raw(self._kem) + sig

    def accept(self, hello, strict=True):
        if not self._srv or self._done or not isinstance(hello, bytes) or len(hello) != HELLO_LEN:
            raise SilentError("handshake fail")
        cx, ck, csig = hello[:32], hello[32:32 + KEM_PUB], hello[32 + KEM_PUB:]
        if hmac.compare_digest(cx, _raw(self._x)):
            raise SilentError("handshake fail")
        if not Identity.check(self._peer, csig, TAG + b":c:" + cx + ck + self._me.pub):
            raise SilentError("handshake fail")

        try:
            dh_ss = self._x.exchange(_xpub(cx))
            if hmac.compare_digest(dh_ss, ZERO):
                raise SilentError("handshake fail")
            kem_ss, kem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(ck).encapsulate()
        except ValueError:
            raise SilentError("handshake fail")

        sp = _raw(self._x)
        sig = self._me.sign(TAG + b":s:" + cx + ck + sp + self._peer)
        resp = kem_ct + sp + sig
        return resp, self._session(dh_ss + kem_ss, cx, sp, strict)

    def finish(self, resp, strict=True):
        if self._srv or self._done or not self._hello_done:
            raise SilentError("state error")
        if not isinstance(resp, bytes) or len(resp) != RESP_LEN:
            raise SilentError("handshake fail")
        kem_ct, sx, ssig = resp[:KEM_CT], resp[KEM_CT:KEM_CT + 32], resp[KEM_CT + 32:]
        if hmac.compare_digest(sx, _raw(self._x)):
            raise SilentError("handshake fail")
        if not Identity.check(self._peer, ssig, TAG + b":s:" + _raw(self._x) + _raw(self._kem) + sx + self._me.pub):
            raise SilentError("handshake fail")
        try:
            dh_ss = self._x.exchange(_xpub(sx))
            if hmac.compare_digest(dh_ss, ZERO):
                raise SilentError("handshake fail")
            ss = dh_ss + self._kem.decapsulate(kem_ct)
        except ValueError:
            raise SilentError("handshake fail")
        return self._session(ss, _raw(self._x), sx, strict)

    def _session(self, ss, cx, sx, strict):
        c_id = self._peer if self._srv else self._me.pub
        s_id = self._me.pub if self._srv else self._peer
        sk = bytearray(kdf(ss, b"root", salt=TAG + cx + sx + c_id + s_id))
        x_priv = self._x
        self._x = None
        self._kem = None
        self._done = True
        try:
            return Session(bytes(sk), x_priv, peer_dh=None if self._srv else sx,
                           strict=strict, is_server=self._srv)
        finally:
            wipe(sk)


class Session:
    def __init__(self, sk, my_dh, peer_dh=None, strict=True, is_server=False, _bare=False):
        _check_secret(sk, "слабый или пустой корень")
        self.strict = strict
        self._srv = is_server
        self._dir = S2C if is_server else C2S
        self._rx_dir = C2S if is_server else S2C
        self._psk = False

        self._dh = my_dh
        self._dh_pub = _raw(my_dh)
        self._peer_dh = peer_dh
        self._rk = bytearray(sk)
        self._cks = self._ckr = None
        self._hks = self._hkr = self._nhks = self._nhkr = None
        self._ns = self._nr = self._pn = 0
        self._skip = {}
        self._closed = False

        if _bare:
            return
        if is_server:
            self._nhks = bytearray(kdf(bytes(sk), b"hk-b", salt=TAG))
            self._nhkr = bytearray(kdf(bytes(sk), b"hk-a", salt=TAG))
        else:
            dh_out = self._dh.exchange(_xpub(peer_dh))
            if hmac.compare_digest(dh_out, ZERO):
                raise ValueError("битый dh собеседника")
            rk, cks, nhks = kdf_rk(bytes(sk), dh_out)
            self._rk, self._cks, self._nhks = bytearray(rk), bytearray(cks), bytearray(nhks)
            self._hks = bytearray(kdf(bytes(sk), b"hk-a", salt=TAG))
            self._nhkr = bytearray(kdf(bytes(sk), b"hk-b", salt=TAG))

    @classmethod
    def psk(cls, key, is_server=False, **kw):
        _check_secret(key, "слабый или пустой psk")
        sk = bytearray(kdf(bytes(key), b"psk-root", salt=TAG))
        try:
            s = cls.__new__(cls)
            Session.__init__(s, bytes(sk), x25519.X25519PrivateKey.generate(),
                             is_server=is_server, _bare=True, **kw)
            s._psk = True
            s._cks = bytearray(kdf(bytes(sk), b"chain:" + s._dir, salt=TAG))
            s._ckr = bytearray(kdf(bytes(sk), b"chain:" + s._rx_dir, salt=TAG))
            s._hks = bytearray(kdf(bytes(sk), b"hdr:" + s._dir, salt=TAG))
            s._hkr = bytearray(kdf(bytes(sk), b"hdr:" + s._rx_dir, salt=TAG))
            return s
        finally:
            wipe(sk)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @staticmethod
    def gen_key():
        return secrets.token_bytes(32)

    @staticmethod
    def _ratchet_calc(rk_bytes, dh_out, cur_dh, peer_pub):
        if hmac.compare_digest(dh_out, ZERO):
            raise SilentError("bad dh")
        rk1, ckr, nhkr = kdf_rk(rk_bytes, dh_out)
        new_dh = x25519.X25519PrivateKey.generate()
        dh_next = new_dh.exchange(_xpub(peer_pub))
        if hmac.compare_digest(dh_next, ZERO):
            raise SilentError("bad dh")
        rk2, cks, nhks = kdf_rk(rk1, dh_next)
        return rk2, cks, ckr, nhks, nhkr, new_dh

    def encrypt(self, data, aad=b""):
        if self._closed:
            raise SilentError("session closed")
        if not isinstance(data, bytes) or not isinstance(aad, bytes):
            raise SilentError("bad input")
        if len(data) > MAX_MSG:
            raise SilentError("payload too large")
        if self._cks is None or self._ns > MAX_CHAIN:
            raise SilentError("state error")

        try:
            ck, k1, k2, n1, n2 = kdf_ck(bytes(self._cks))
            n = self._ns
            hdr = struct.pack(HDR_FMT, VER, self._dh_pub, self._pn, n)
            enc_hdr = secrets.token_bytes(12)
            enc_hdr += AESGCM(bytes(self._hks)).encrypt(enc_hdr, hdr, b"")

            pt = struct.pack("!I", len(data)) + data
            rem = PAD - (len(pt) % PAD)
            if rem < MIN_PAD:
                rem += PAD
            pt += secrets.token_bytes(rem)

            aad_full = aad + enc_hdr
            c1 = ChaCha20Poly1305(k1).encrypt(n1, pt, aad_full)
            c2 = AESGCM(k2).encrypt(n2, c1, aad_full)

            wipe(self._cks)
            self._cks = bytearray(ck)
            self._ns += 1
            return enc_hdr + c2
        except Exception as e:
            if isinstance(e, SilentError):
                raise
            raise SilentError("encrypt fail")

    def decrypt(self, pkt, aad=b""):
        if self._closed:
            raise SilentError("session closed")
        if not isinstance(pkt, bytes) or not isinstance(aad, bytes):
            raise SilentError("decrypt fail")
        if len(pkt) < ENC_HDR_LEN + 96 or len(pkt) > MAX_MSG + 1024:
            raise SilentError("decrypt fail")

        enc_hdr, body = pkt[:ENC_HDR_LEN], pkt[ENC_HDR_LEN:]

        if not self.strict:
            for key in list(self._skip):
                hdr = self._hdec(key[0], enc_hdr)
                if hdr is not None and hdr[3] == key[1]:
                    k1, k2, n1, n2 = self._skip[key]
                    plain = self._open(bytes(k1), bytes(k2), n1, n2, aad, enc_hdr, body)
                    self._skip.pop(key)
                    wipe(k1)
                    wipe(k2)
                    return plain

        # крутим в песочнице: если тело битое — рабочий стейт сессии не трогаем
        tmp_rk = bytearray(self._rk)
        tmp_cks = bytearray(self._cks) if self._cks is not None else None
        tmp_ckr = bytearray(self._ckr) if self._ckr is not None else None
        tmp_hks = bytearray(self._hks) if self._hks is not None else None
        tmp_hkr = bytearray(self._hkr) if self._hkr is not None else None
        tmp_nhks = bytearray(self._nhks) if self._nhks is not None else None
        tmp_nhkr = bytearray(self._nhkr) if self._nhkr is not None else None
        tmp_dh = self._dh
        tmp_dh_pub = self._dh_pub
        tmp_peer_dh = self._peer_dh
        tmp_ns, tmp_nr, tmp_pn = self._ns, self._nr, self._pn
        staged_skip = []

        try:
            hdr, dh_ratchet = self._hdr(enc_hdr)
            dh, pn, n = hdr[1], hdr[2], hdr[3]

            if dh_ratchet and not self._psk:
                if self.strict:
                    if pn != tmp_nr or n != 0:
                        raise SilentError()
                else:
                    if pn - tmp_nr > MAX_SKIP or n > MAX_SKIP:
                        raise SilentError()
                    if tmp_ckr is not None:
                        while tmp_nr < pn:
                            ck, sk1, sk2, sn1, sn2 = kdf_ck(bytes(tmp_ckr))
                            wipe(tmp_ckr)
                            tmp_ckr = bytearray(ck)
                            staged_skip.append(((bytes(tmp_hkr), tmp_nr), (bytearray(sk1), bytearray(sk2), sn1, sn2)))
                            tmp_nr += 1

                dh_out = tmp_dh.exchange(_xpub(dh))
                rk2, cks, ckr, nhks, nhkr, new_dh = self._ratchet_calc(bytes(tmp_rk), dh_out, tmp_dh, dh)
                wipe(tmp_hks)
                wipe(tmp_hkr)
                tmp_hks, tmp_hkr = tmp_nhks, tmp_nhkr
                wipe(tmp_rk)
                wipe(tmp_cks)
                wipe(tmp_ckr)
                tmp_rk, tmp_cks, tmp_ckr = bytearray(rk2), bytearray(cks), bytearray(ckr)
                tmp_nhks, tmp_nhkr = bytearray(nhks), bytearray(nhkr)
                tmp_dh = new_dh
                tmp_dh_pub = _raw(new_dh)
                tmp_peer_dh = dh
                tmp_pn, tmp_ns, tmp_nr = tmp_ns, 0, 0

                if not self.strict:
                    while tmp_nr < n:
                        ck, sk1, sk2, sn1, sn2 = kdf_ck(bytes(tmp_ckr))
                        wipe(tmp_ckr)
                        tmp_ckr = bytearray(ck)
                        staged_skip.append(((bytes(tmp_hkr), tmp_nr), (bytearray(sk1), bytearray(sk2), sn1, sn2)))
                        tmp_nr += 1
            else:
                if dh != tmp_peer_dh and not self._psk:
                    raise SilentError()
                if self.strict:
                    if n != tmp_nr:
                        raise SilentError()
                else:
                    if n - tmp_nr > MAX_SKIP:
                        raise SilentError()
                    while tmp_nr < n:
                        ck, sk1, sk2, sn1, sn2 = kdf_ck(bytes(tmp_ckr))
                        wipe(tmp_ckr)
                        tmp_ckr = bytearray(ck)
                        staged_skip.append(((bytes(tmp_hkr), tmp_nr), (bytearray(sk1), bytearray(sk2), sn1, sn2)))
                        tmp_nr += 1

            ck, k1, k2, n1, n2 = kdf_ck(bytes(tmp_ckr))
            wipe(tmp_ckr)
            tmp_ckr = bytearray(ck)
            tmp_nr += 1

            plain = self._open(k1, k2, n1, n2, aad, enc_hdr, body)

            # оба AEAD-тега сошлись — атомарно фиксируем новый стейт
            for old in (self._rk, self._cks, self._ckr, self._hks, self._hkr, self._nhks, self._nhkr):
                wipe(old)
            self._rk, self._cks, self._ckr = tmp_rk, tmp_cks, tmp_ckr
            self._hks, self._hkr = tmp_hks, tmp_hkr
            self._nhks, self._nhkr = tmp_nhks, tmp_nhkr
            self._dh, self._dh_pub, self._peer_dh = tmp_dh, tmp_dh_pub, tmp_peer_dh
            self._ns, self._nr, self._pn = tmp_ns, tmp_nr, tmp_pn

            for k_skip, v_skip in staged_skip:
                if len(self._skip) >= CACHE_MAX:
                    for old_k in sorted(self._skip)[:-1]:
                        ok1, ok2, _, _ = self._skip.pop(old_k)
                        wipe(ok1)
                        wipe(ok2)
                self._skip[k_skip] = v_skip

            return plain
        except Exception as e:
            for buf in (tmp_rk, tmp_cks, tmp_ckr, tmp_hks, tmp_hkr, tmp_nhks, tmp_nhkr):
                wipe(buf)
            for _, (sk1, sk2, _, _) in staged_skip:
                wipe(sk1)
                wipe(sk2)
            if isinstance(e, SilentError):
                raise
            raise SilentError("decrypt fail")

    def _hdr(self, enc_hdr):
        h = self._hdec(self._hkr, enc_hdr)
        if h is not None:
            return h, False
        h = self._hdec(self._nhkr, enc_hdr)
        if h is not None:
            return h, True
        raise SilentError()

    @staticmethod
    def _hdec(hk, enc_hdr):
        if hk is None:
            return None
        try:
            raw = AESGCM(bytes(hk)).decrypt(enc_hdr[:12], enc_hdr[12:], b"")
            hdr = struct.unpack(HDR_FMT, raw)
            if hdr[0] != VER:
                return None
            return hdr
        except Exception:
            return None

    def _open(self, k1, k2, n1, n2, aad, enc_hdr, body):
        aad_full = aad + enc_hdr
        c1 = AESGCM(k2).decrypt(n2, body, aad_full)
        pt = ChaCha20Poly1305(k1).decrypt(n1, c1, aad_full)
        m = struct.unpack("!I", pt[:4])[0]
        if m > len(pt) - 4:
            raise SilentError()
        return pt[4:4 + m]

    def close(self):
        if self._closed:
            return
        self._closed = True
        for name in ("_rk", "_cks", "_ckr", "_hks", "_hkr", "_nhks", "_nhkr"):
            wipe(getattr(self, name, None))
        for k1, k2, _, _ in self._skip.values():
            wipe(k1)
            wipe(k2)
        self._skip.clear()


def _wire_size(budget):
    pt = budget + 4
    rem = PAD - (pt % PAD)
    if rem < MIN_PAD:
        rem += PAD
    return ENC_HDR_LEN + pt + rem + 32


def _emit_padding(n):
    return secrets.token_bytes(n)


class Slicer:
    def __init__(self, sess, budget=DEFAULT_BUDGET):
        if not isinstance(sess, Session):
            raise ValueError("нужна Session")
        if not sess.strict:
            raise ValueError("Slicer требует строгого порядка пакетов (strict=True)")
        if not isinstance(budget, int) or not (16 <= budget <= 65535):
            raise ValueError("бюджет от 16 до 65535 байт")
        self._s = sess
        self._budget = budget
        self.frame = _wire_size(budget)
        self._q = []
        self._pend = None
        self._rx = {}
        self._rx_bytes = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def send(self, chan, data):
        if not 1 <= chan <= MAX_CHAN:
            raise SilentError("chan 1..127")
        if not isinstance(data, (bytes, bytearray)):
            raise SilentError("данные — байты")
        if self._s._closed:
            raise SilentError("session closed")
        self._q.append((chan, bytes(data)))

    def flush(self, cover=False):
        out = []
        while True:
            body = self._pack()
            if not body:
                if cover:
                    out.append(self._emit(b""))
                break
            out.append(self._emit(body))
            if self._q or self._pend:
                continue
            break
        if not out and cover:
            out.append(self._emit(b""))
        return out or None

    def pulse(self):
        return self._emit(b"")

    def _pack(self):
        recs = b""
        space = self._budget - 2
        while space >= 4:
            if self._pend:
                chan, rem = self._pend
                take = min(len(rem), space - 3)
                recs += struct.pack("!BH", chan, take) + rem[:take]
                rem = rem[take:]
                self._pend = (chan, rem) if rem else None
                space -= 3 + take
                continue
            if not self._q or space < 7:
                break
            chan, data = self._q.pop(0)
            n = len(data)
            if n + 7 <= space:
                recs += struct.pack("!BIH", chan | START, n, n) + data
                space -= 7 + n
            else:
                take = space - 7
                recs += struct.pack("!BIH", chan | START, n, take) + data[:take]
                self._pend = (chan, data[take:])
                space -= 7 + take
        return recs

    def _emit(self, recs):
        pt = struct.pack("!H", len(recs)) + recs
        pt += _emit_padding(self._budget - len(pt))
        return self._s.encrypt(pt)

    def feed(self, frame):
        if not isinstance(frame, (bytes, bytearray)):
            raise SilentError("кадр — байты")
        if len(frame) != self.frame:
            raise SilentError("размер кадра не наш")
        pt = self._s.decrypt(bytes(frame))
        if len(pt) != self._budget:
            raise SilentError("битый срез")
        blen = struct.unpack("!H", pt[:2])[0]
        if 2 + blen > len(pt):
            raise SilentError("битый срез")
        out = []
        i = 2
        end = 2 + blen
        while i < end:
            if i + 3 > end:
                raise SilentError("битый срез")
            c = pt[i]
            chan = c & 0x7F
            if not 1 <= chan <= MAX_CHAN:
                raise SilentError("битый срез")
            if c & START:
                if i + 7 > end:
                    raise SilentError("битый срез")
                total = struct.unpack("!I", pt[i + 1:i + 5])[0]
                flen = struct.unpack("!H", pt[i + 5:i + 7])[0]
                if i + 7 + flen > end:
                    raise SilentError("битый срез")
                chunk = pt[i + 7:i + 7 + flen]
                i += 7 + flen
                if chan in self._rx:
                    raise SilentError("канал занят")
                if total > self._budget * 4096 or total > MAX_RX_BUF:
                    raise SilentError("слишком длинное сообщение")
                rest = total - len(chunk)
                if rest < 0:
                    raise SilentError("битый срез")
                if rest == 0:
                    out.append((chan, bytes(chunk)))
                else:
                    if self._rx_bytes + len(chunk) > MAX_RX_BUF:
                        raise SilentError("переполнен буфер потоков")
                    self._rx[chan] = [rest, bytearray(chunk)]
                    self._rx_bytes += len(chunk)
            else:
                flen = struct.unpack("!H", pt[i + 1:i + 3])[0]
                if i + 3 + flen > end:
                    raise SilentError("битый срез")
                chunk = pt[i + 3:i + 3 + flen]
                i += 3 + flen
                if chan not in self._rx:
                    raise SilentError("кусок без начала")
                left, buf = self._rx[chan]
                if flen > left:
                    raise SilentError("битый срез")
                if self._rx_bytes + flen > MAX_RX_BUF:
                    raise SilentError("переполнен буфер потоков")
                buf += chunk
                self._rx_bytes += flen
                left -= flen
                if left == 0:
                    self._rx_bytes -= len(buf)
                    out.append((chan, bytes(buf)))
                    del self._rx[chan]
                else:
                    self._rx[chan] = [left, buf]
        return out

    def reset_chan(self, chan):
        if chan in self._rx:
            _, buf = self._rx.pop(chan)
            self._rx_bytes -= len(buf)
            wipe(buf)

    def pending(self):
        return sorted(self._rx)

    def close(self):
        for _, buf in self._rx.values():
            wipe(buf)
        self._rx.clear()
        self._rx_bytes = 0
        self._s.close()


RCryptoError = SilentError
RCryptoIdentity = Identity
RCryptoHandshake = Handshake
RCryptoSession = Session
RCryptoSlicer = Slicer
