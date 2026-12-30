var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __commonJS = (cb, mod) => function __require() {
  try {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  } catch (e) {
    throw mod = 0, e;
  }
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));

// ../../node_modules/.pnpm/base64-js@1.5.1/node_modules/base64-js/index.js
var require_base64_js = __commonJS({
  "../../node_modules/.pnpm/base64-js@1.5.1/node_modules/base64-js/index.js"(exports) {
    "use strict";
    exports.byteLength = byteLength;
    exports.toByteArray = toByteArray;
    exports.fromByteArray = fromByteArray;
    var lookup = [];
    var revLookup = [];
    var Arr = typeof Uint8Array !== "undefined" ? Uint8Array : Array;
    var code = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (i = 0, len = code.length; i < len; ++i) {
      lookup[i] = code[i];
      revLookup[code.charCodeAt(i)] = i;
    }
    var i;
    var len;
    revLookup["-".charCodeAt(0)] = 62;
    revLookup["_".charCodeAt(0)] = 63;
    function getLens(b64) {
      var len2 = b64.length;
      if (len2 % 4 > 0) {
        throw new Error("Invalid string. Length must be a multiple of 4");
      }
      var validLen = b64.indexOf("=");
      if (validLen === -1) validLen = len2;
      var placeHoldersLen = validLen === len2 ? 0 : 4 - validLen % 4;
      return [validLen, placeHoldersLen];
    }
    function byteLength(b64) {
      var lens = getLens(b64);
      var validLen = lens[0];
      var placeHoldersLen = lens[1];
      return (validLen + placeHoldersLen) * 3 / 4 - placeHoldersLen;
    }
    function _byteLength(b64, validLen, placeHoldersLen) {
      return (validLen + placeHoldersLen) * 3 / 4 - placeHoldersLen;
    }
    function toByteArray(b64) {
      var tmp;
      var lens = getLens(b64);
      var validLen = lens[0];
      var placeHoldersLen = lens[1];
      var arr = new Arr(_byteLength(b64, validLen, placeHoldersLen));
      var curByte = 0;
      var len2 = placeHoldersLen > 0 ? validLen - 4 : validLen;
      var i2;
      for (i2 = 0; i2 < len2; i2 += 4) {
        tmp = revLookup[b64.charCodeAt(i2)] << 18 | revLookup[b64.charCodeAt(i2 + 1)] << 12 | revLookup[b64.charCodeAt(i2 + 2)] << 6 | revLookup[b64.charCodeAt(i2 + 3)];
        arr[curByte++] = tmp >> 16 & 255;
        arr[curByte++] = tmp >> 8 & 255;
        arr[curByte++] = tmp & 255;
      }
      if (placeHoldersLen === 2) {
        tmp = revLookup[b64.charCodeAt(i2)] << 2 | revLookup[b64.charCodeAt(i2 + 1)] >> 4;
        arr[curByte++] = tmp & 255;
      }
      if (placeHoldersLen === 1) {
        tmp = revLookup[b64.charCodeAt(i2)] << 10 | revLookup[b64.charCodeAt(i2 + 1)] << 4 | revLookup[b64.charCodeAt(i2 + 2)] >> 2;
        arr[curByte++] = tmp >> 8 & 255;
        arr[curByte++] = tmp & 255;
      }
      return arr;
    }
    function tripletToBase64(num) {
      return lookup[num >> 18 & 63] + lookup[num >> 12 & 63] + lookup[num >> 6 & 63] + lookup[num & 63];
    }
    function encodeChunk(uint8, start, end) {
      var tmp;
      var output = [];
      for (var i2 = start; i2 < end; i2 += 3) {
        tmp = (uint8[i2] << 16 & 16711680) + (uint8[i2 + 1] << 8 & 65280) + (uint8[i2 + 2] & 255);
        output.push(tripletToBase64(tmp));
      }
      return output.join("");
    }
    function fromByteArray(uint8) {
      var tmp;
      var len2 = uint8.length;
      var extraBytes = len2 % 3;
      var parts = [];
      var maxChunkLength = 16383;
      for (var i2 = 0, len22 = len2 - extraBytes; i2 < len22; i2 += maxChunkLength) {
        parts.push(encodeChunk(uint8, i2, i2 + maxChunkLength > len22 ? len22 : i2 + maxChunkLength));
      }
      if (extraBytes === 1) {
        tmp = uint8[len2 - 1];
        parts.push(
          lookup[tmp >> 2] + lookup[tmp << 4 & 63] + "=="
        );
      } else if (extraBytes === 2) {
        tmp = (uint8[len2 - 2] << 8) + uint8[len2 - 1];
        parts.push(
          lookup[tmp >> 10] + lookup[tmp >> 4 & 63] + lookup[tmp << 2 & 63] + "="
        );
      }
      return parts.join("");
    }
  }
});

// ../../node_modules/.pnpm/ieee754@1.2.1/node_modules/ieee754/index.js
var require_ieee754 = __commonJS({
  "../../node_modules/.pnpm/ieee754@1.2.1/node_modules/ieee754/index.js"(exports) {
    exports.read = function(buffer, offset, isLE, mLen, nBytes) {
      var e, m;
      var eLen = nBytes * 8 - mLen - 1;
      var eMax = (1 << eLen) - 1;
      var eBias = eMax >> 1;
      var nBits = -7;
      var i = isLE ? nBytes - 1 : 0;
      var d = isLE ? -1 : 1;
      var s = buffer[offset + i];
      i += d;
      e = s & (1 << -nBits) - 1;
      s >>= -nBits;
      nBits += eLen;
      for (; nBits > 0; e = e * 256 + buffer[offset + i], i += d, nBits -= 8) {
      }
      m = e & (1 << -nBits) - 1;
      e >>= -nBits;
      nBits += mLen;
      for (; nBits > 0; m = m * 256 + buffer[offset + i], i += d, nBits -= 8) {
      }
      if (e === 0) {
        e = 1 - eBias;
      } else if (e === eMax) {
        return m ? NaN : (s ? -1 : 1) * Infinity;
      } else {
        m = m + Math.pow(2, mLen);
        e = e - eBias;
      }
      return (s ? -1 : 1) * m * Math.pow(2, e - mLen);
    };
    exports.write = function(buffer, value, offset, isLE, mLen, nBytes) {
      var e, m, c;
      var eLen = nBytes * 8 - mLen - 1;
      var eMax = (1 << eLen) - 1;
      var eBias = eMax >> 1;
      var rt = mLen === 23 ? Math.pow(2, -24) - Math.pow(2, -77) : 0;
      var i = isLE ? 0 : nBytes - 1;
      var d = isLE ? 1 : -1;
      var s = value < 0 || value === 0 && 1 / value < 0 ? 1 : 0;
      value = Math.abs(value);
      if (isNaN(value) || value === Infinity) {
        m = isNaN(value) ? 1 : 0;
        e = eMax;
      } else {
        e = Math.floor(Math.log(value) / Math.LN2);
        if (value * (c = Math.pow(2, -e)) < 1) {
          e--;
          c *= 2;
        }
        if (e + eBias >= 1) {
          value += rt / c;
        } else {
          value += rt * Math.pow(2, 1 - eBias);
        }
        if (value * c >= 2) {
          e++;
          c /= 2;
        }
        if (e + eBias >= eMax) {
          m = 0;
          e = eMax;
        } else if (e + eBias >= 1) {
          m = (value * c - 1) * Math.pow(2, mLen);
          e = e + eBias;
        } else {
          m = value * Math.pow(2, eBias - 1) * Math.pow(2, mLen);
          e = 0;
        }
      }
      for (; mLen >= 8; buffer[offset + i] = m & 255, i += d, m /= 256, mLen -= 8) {
      }
      e = e << mLen | m;
      eLen += mLen;
      for (; eLen > 0; buffer[offset + i] = e & 255, i += d, e /= 256, eLen -= 8) {
      }
      buffer[offset + i - d] |= s * 128;
    };
  }
});

// ../../node_modules/.pnpm/buffer@6.0.3/node_modules/buffer/index.js
var require_buffer = __commonJS({
  "../../node_modules/.pnpm/buffer@6.0.3/node_modules/buffer/index.js"(exports) {
    "use strict";
    var base64 = require_base64_js();
    var ieee754 = require_ieee754();
    var customInspectSymbol = typeof Symbol === "function" && typeof Symbol["for"] === "function" ? Symbol["for"]("nodejs.util.inspect.custom") : null;
    exports.Buffer = Buffer9;
    exports.SlowBuffer = SlowBuffer;
    exports.INSPECT_MAX_BYTES = 50;
    var K_MAX_LENGTH = 2147483647;
    exports.kMaxLength = K_MAX_LENGTH;
    Buffer9.TYPED_ARRAY_SUPPORT = typedArraySupport();
    if (!Buffer9.TYPED_ARRAY_SUPPORT && typeof console !== "undefined" && typeof console.error === "function") {
      console.error(
        "This browser lacks typed array (Uint8Array) support which is required by `buffer` v5.x. Use `buffer` v4.x if you require old browser support."
      );
    }
    function typedArraySupport() {
      try {
        const arr = new Uint8Array(1);
        const proto = { foo: function() {
          return 42;
        } };
        Object.setPrototypeOf(proto, Uint8Array.prototype);
        Object.setPrototypeOf(arr, proto);
        return arr.foo() === 42;
      } catch (e) {
        return false;
      }
    }
    Object.defineProperty(Buffer9.prototype, "parent", {
      enumerable: true,
      get: function() {
        if (!Buffer9.isBuffer(this)) return void 0;
        return this.buffer;
      }
    });
    Object.defineProperty(Buffer9.prototype, "offset", {
      enumerable: true,
      get: function() {
        if (!Buffer9.isBuffer(this)) return void 0;
        return this.byteOffset;
      }
    });
    function createBuffer(length) {
      if (length > K_MAX_LENGTH) {
        throw new RangeError('The value "' + length + '" is invalid for option "size"');
      }
      const buf = new Uint8Array(length);
      Object.setPrototypeOf(buf, Buffer9.prototype);
      return buf;
    }
    function Buffer9(arg, encodingOrOffset, length) {
      if (typeof arg === "number") {
        if (typeof encodingOrOffset === "string") {
          throw new TypeError(
            'The "string" argument must be of type string. Received type number'
          );
        }
        return allocUnsafe(arg);
      }
      return from(arg, encodingOrOffset, length);
    }
    Buffer9.poolSize = 8192;
    function from(value, encodingOrOffset, length) {
      if (typeof value === "string") {
        return fromString(value, encodingOrOffset);
      }
      if (ArrayBuffer.isView(value)) {
        return fromArrayView(value);
      }
      if (value == null) {
        throw new TypeError(
          "The first argument must be one of type string, Buffer, ArrayBuffer, Array, or Array-like Object. Received type " + typeof value
        );
      }
      if (isInstance(value, ArrayBuffer) || value && isInstance(value.buffer, ArrayBuffer)) {
        return fromArrayBuffer(value, encodingOrOffset, length);
      }
      if (typeof SharedArrayBuffer !== "undefined" && (isInstance(value, SharedArrayBuffer) || value && isInstance(value.buffer, SharedArrayBuffer))) {
        return fromArrayBuffer(value, encodingOrOffset, length);
      }
      if (typeof value === "number") {
        throw new TypeError(
          'The "value" argument must not be of type number. Received type number'
        );
      }
      const valueOf = value.valueOf && value.valueOf();
      if (valueOf != null && valueOf !== value) {
        return Buffer9.from(valueOf, encodingOrOffset, length);
      }
      const b = fromObject(value);
      if (b) return b;
      if (typeof Symbol !== "undefined" && Symbol.toPrimitive != null && typeof value[Symbol.toPrimitive] === "function") {
        return Buffer9.from(value[Symbol.toPrimitive]("string"), encodingOrOffset, length);
      }
      throw new TypeError(
        "The first argument must be one of type string, Buffer, ArrayBuffer, Array, or Array-like Object. Received type " + typeof value
      );
    }
    Buffer9.from = function(value, encodingOrOffset, length) {
      return from(value, encodingOrOffset, length);
    };
    Object.setPrototypeOf(Buffer9.prototype, Uint8Array.prototype);
    Object.setPrototypeOf(Buffer9, Uint8Array);
    function assertSize(size) {
      if (typeof size !== "number") {
        throw new TypeError('"size" argument must be of type number');
      } else if (size < 0) {
        throw new RangeError('The value "' + size + '" is invalid for option "size"');
      }
    }
    function alloc(size, fill, encoding) {
      assertSize(size);
      if (size <= 0) {
        return createBuffer(size);
      }
      if (fill !== void 0) {
        return typeof encoding === "string" ? createBuffer(size).fill(fill, encoding) : createBuffer(size).fill(fill);
      }
      return createBuffer(size);
    }
    Buffer9.alloc = function(size, fill, encoding) {
      return alloc(size, fill, encoding);
    };
    function allocUnsafe(size) {
      assertSize(size);
      return createBuffer(size < 0 ? 0 : checked(size) | 0);
    }
    Buffer9.allocUnsafe = function(size) {
      return allocUnsafe(size);
    };
    Buffer9.allocUnsafeSlow = function(size) {
      return allocUnsafe(size);
    };
    function fromString(string, encoding) {
      if (typeof encoding !== "string" || encoding === "") {
        encoding = "utf8";
      }
      if (!Buffer9.isEncoding(encoding)) {
        throw new TypeError("Unknown encoding: " + encoding);
      }
      const length = byteLength(string, encoding) | 0;
      let buf = createBuffer(length);
      const actual = buf.write(string, encoding);
      if (actual !== length) {
        buf = buf.slice(0, actual);
      }
      return buf;
    }
    function fromArrayLike(array) {
      const length = array.length < 0 ? 0 : checked(array.length) | 0;
      const buf = createBuffer(length);
      for (let i = 0; i < length; i += 1) {
        buf[i] = array[i] & 255;
      }
      return buf;
    }
    function fromArrayView(arrayView) {
      if (isInstance(arrayView, Uint8Array)) {
        const copy = new Uint8Array(arrayView);
        return fromArrayBuffer(copy.buffer, copy.byteOffset, copy.byteLength);
      }
      return fromArrayLike(arrayView);
    }
    function fromArrayBuffer(array, byteOffset, length) {
      if (byteOffset < 0 || array.byteLength < byteOffset) {
        throw new RangeError('"offset" is outside of buffer bounds');
      }
      if (array.byteLength < byteOffset + (length || 0)) {
        throw new RangeError('"length" is outside of buffer bounds');
      }
      let buf;
      if (byteOffset === void 0 && length === void 0) {
        buf = new Uint8Array(array);
      } else if (length === void 0) {
        buf = new Uint8Array(array, byteOffset);
      } else {
        buf = new Uint8Array(array, byteOffset, length);
      }
      Object.setPrototypeOf(buf, Buffer9.prototype);
      return buf;
    }
    function fromObject(obj) {
      if (Buffer9.isBuffer(obj)) {
        const len = checked(obj.length) | 0;
        const buf = createBuffer(len);
        if (buf.length === 0) {
          return buf;
        }
        obj.copy(buf, 0, 0, len);
        return buf;
      }
      if (obj.length !== void 0) {
        if (typeof obj.length !== "number" || numberIsNaN(obj.length)) {
          return createBuffer(0);
        }
        return fromArrayLike(obj);
      }
      if (obj.type === "Buffer" && Array.isArray(obj.data)) {
        return fromArrayLike(obj.data);
      }
    }
    function checked(length) {
      if (length >= K_MAX_LENGTH) {
        throw new RangeError("Attempt to allocate Buffer larger than maximum size: 0x" + K_MAX_LENGTH.toString(16) + " bytes");
      }
      return length | 0;
    }
    function SlowBuffer(length) {
      if (+length != length) {
        length = 0;
      }
      return Buffer9.alloc(+length);
    }
    Buffer9.isBuffer = function isBuffer(b) {
      return b != null && b._isBuffer === true && b !== Buffer9.prototype;
    };
    Buffer9.compare = function compare(a, b) {
      if (isInstance(a, Uint8Array)) a = Buffer9.from(a, a.offset, a.byteLength);
      if (isInstance(b, Uint8Array)) b = Buffer9.from(b, b.offset, b.byteLength);
      if (!Buffer9.isBuffer(a) || !Buffer9.isBuffer(b)) {
        throw new TypeError(
          'The "buf1", "buf2" arguments must be one of type Buffer or Uint8Array'
        );
      }
      if (a === b) return 0;
      let x = a.length;
      let y = b.length;
      for (let i = 0, len = Math.min(x, y); i < len; ++i) {
        if (a[i] !== b[i]) {
          x = a[i];
          y = b[i];
          break;
        }
      }
      if (x < y) return -1;
      if (y < x) return 1;
      return 0;
    };
    Buffer9.isEncoding = function isEncoding(encoding) {
      switch (String(encoding).toLowerCase()) {
        case "hex":
        case "utf8":
        case "utf-8":
        case "ascii":
        case "latin1":
        case "binary":
        case "base64":
        case "ucs2":
        case "ucs-2":
        case "utf16le":
        case "utf-16le":
          return true;
        default:
          return false;
      }
    };
    Buffer9.concat = function concat(list, length) {
      if (!Array.isArray(list)) {
        throw new TypeError('"list" argument must be an Array of Buffers');
      }
      if (list.length === 0) {
        return Buffer9.alloc(0);
      }
      let i;
      if (length === void 0) {
        length = 0;
        for (i = 0; i < list.length; ++i) {
          length += list[i].length;
        }
      }
      const buffer = Buffer9.allocUnsafe(length);
      let pos = 0;
      for (i = 0; i < list.length; ++i) {
        let buf = list[i];
        if (isInstance(buf, Uint8Array)) {
          if (pos + buf.length > buffer.length) {
            if (!Buffer9.isBuffer(buf)) buf = Buffer9.from(buf);
            buf.copy(buffer, pos);
          } else {
            Uint8Array.prototype.set.call(
              buffer,
              buf,
              pos
            );
          }
        } else if (!Buffer9.isBuffer(buf)) {
          throw new TypeError('"list" argument must be an Array of Buffers');
        } else {
          buf.copy(buffer, pos);
        }
        pos += buf.length;
      }
      return buffer;
    };
    function byteLength(string, encoding) {
      if (Buffer9.isBuffer(string)) {
        return string.length;
      }
      if (ArrayBuffer.isView(string) || isInstance(string, ArrayBuffer)) {
        return string.byteLength;
      }
      if (typeof string !== "string") {
        throw new TypeError(
          'The "string" argument must be one of type string, Buffer, or ArrayBuffer. Received type ' + typeof string
        );
      }
      const len = string.length;
      const mustMatch = arguments.length > 2 && arguments[2] === true;
      if (!mustMatch && len === 0) return 0;
      let loweredCase = false;
      for (; ; ) {
        switch (encoding) {
          case "ascii":
          case "latin1":
          case "binary":
            return len;
          case "utf8":
          case "utf-8":
            return utf8ToBytes(string).length;
          case "ucs2":
          case "ucs-2":
          case "utf16le":
          case "utf-16le":
            return len * 2;
          case "hex":
            return len >>> 1;
          case "base64":
            return base64ToBytes(string).length;
          default:
            if (loweredCase) {
              return mustMatch ? -1 : utf8ToBytes(string).length;
            }
            encoding = ("" + encoding).toLowerCase();
            loweredCase = true;
        }
      }
    }
    Buffer9.byteLength = byteLength;
    function slowToString(encoding, start, end) {
      let loweredCase = false;
      if (start === void 0 || start < 0) {
        start = 0;
      }
      if (start > this.length) {
        return "";
      }
      if (end === void 0 || end > this.length) {
        end = this.length;
      }
      if (end <= 0) {
        return "";
      }
      end >>>= 0;
      start >>>= 0;
      if (end <= start) {
        return "";
      }
      if (!encoding) encoding = "utf8";
      while (true) {
        switch (encoding) {
          case "hex":
            return hexSlice(this, start, end);
          case "utf8":
          case "utf-8":
            return utf8Slice(this, start, end);
          case "ascii":
            return asciiSlice(this, start, end);
          case "latin1":
          case "binary":
            return latin1Slice(this, start, end);
          case "base64":
            return base64Slice(this, start, end);
          case "ucs2":
          case "ucs-2":
          case "utf16le":
          case "utf-16le":
            return utf16leSlice(this, start, end);
          default:
            if (loweredCase) throw new TypeError("Unknown encoding: " + encoding);
            encoding = (encoding + "").toLowerCase();
            loweredCase = true;
        }
      }
    }
    Buffer9.prototype._isBuffer = true;
    function swap(b, n, m) {
      const i = b[n];
      b[n] = b[m];
      b[m] = i;
    }
    Buffer9.prototype.swap16 = function swap16() {
      const len = this.length;
      if (len % 2 !== 0) {
        throw new RangeError("Buffer size must be a multiple of 16-bits");
      }
      for (let i = 0; i < len; i += 2) {
        swap(this, i, i + 1);
      }
      return this;
    };
    Buffer9.prototype.swap32 = function swap32() {
      const len = this.length;
      if (len % 4 !== 0) {
        throw new RangeError("Buffer size must be a multiple of 32-bits");
      }
      for (let i = 0; i < len; i += 4) {
        swap(this, i, i + 3);
        swap(this, i + 1, i + 2);
      }
      return this;
    };
    Buffer9.prototype.swap64 = function swap64() {
      const len = this.length;
      if (len % 8 !== 0) {
        throw new RangeError("Buffer size must be a multiple of 64-bits");
      }
      for (let i = 0; i < len; i += 8) {
        swap(this, i, i + 7);
        swap(this, i + 1, i + 6);
        swap(this, i + 2, i + 5);
        swap(this, i + 3, i + 4);
      }
      return this;
    };
    Buffer9.prototype.toString = function toString() {
      const length = this.length;
      if (length === 0) return "";
      if (arguments.length === 0) return utf8Slice(this, 0, length);
      return slowToString.apply(this, arguments);
    };
    Buffer9.prototype.toLocaleString = Buffer9.prototype.toString;
    Buffer9.prototype.equals = function equals(b) {
      if (!Buffer9.isBuffer(b)) throw new TypeError("Argument must be a Buffer");
      if (this === b) return true;
      return Buffer9.compare(this, b) === 0;
    };
    Buffer9.prototype.inspect = function inspect() {
      let str = "";
      const max = exports.INSPECT_MAX_BYTES;
      str = this.toString("hex", 0, max).replace(/(.{2})/g, "$1 ").trim();
      if (this.length > max) str += " ... ";
      return "<Buffer " + str + ">";
    };
    if (customInspectSymbol) {
      Buffer9.prototype[customInspectSymbol] = Buffer9.prototype.inspect;
    }
    Buffer9.prototype.compare = function compare(target, start, end, thisStart, thisEnd) {
      if (isInstance(target, Uint8Array)) {
        target = Buffer9.from(target, target.offset, target.byteLength);
      }
      if (!Buffer9.isBuffer(target)) {
        throw new TypeError(
          'The "target" argument must be one of type Buffer or Uint8Array. Received type ' + typeof target
        );
      }
      if (start === void 0) {
        start = 0;
      }
      if (end === void 0) {
        end = target ? target.length : 0;
      }
      if (thisStart === void 0) {
        thisStart = 0;
      }
      if (thisEnd === void 0) {
        thisEnd = this.length;
      }
      if (start < 0 || end > target.length || thisStart < 0 || thisEnd > this.length) {
        throw new RangeError("out of range index");
      }
      if (thisStart >= thisEnd && start >= end) {
        return 0;
      }
      if (thisStart >= thisEnd) {
        return -1;
      }
      if (start >= end) {
        return 1;
      }
      start >>>= 0;
      end >>>= 0;
      thisStart >>>= 0;
      thisEnd >>>= 0;
      if (this === target) return 0;
      let x = thisEnd - thisStart;
      let y = end - start;
      const len = Math.min(x, y);
      const thisCopy = this.slice(thisStart, thisEnd);
      const targetCopy = target.slice(start, end);
      for (let i = 0; i < len; ++i) {
        if (thisCopy[i] !== targetCopy[i]) {
          x = thisCopy[i];
          y = targetCopy[i];
          break;
        }
      }
      if (x < y) return -1;
      if (y < x) return 1;
      return 0;
    };
    function bidirectionalIndexOf(buffer, val, byteOffset, encoding, dir) {
      if (buffer.length === 0) return -1;
      if (typeof byteOffset === "string") {
        encoding = byteOffset;
        byteOffset = 0;
      } else if (byteOffset > 2147483647) {
        byteOffset = 2147483647;
      } else if (byteOffset < -2147483648) {
        byteOffset = -2147483648;
      }
      byteOffset = +byteOffset;
      if (numberIsNaN(byteOffset)) {
        byteOffset = dir ? 0 : buffer.length - 1;
      }
      if (byteOffset < 0) byteOffset = buffer.length + byteOffset;
      if (byteOffset >= buffer.length) {
        if (dir) return -1;
        else byteOffset = buffer.length - 1;
      } else if (byteOffset < 0) {
        if (dir) byteOffset = 0;
        else return -1;
      }
      if (typeof val === "string") {
        val = Buffer9.from(val, encoding);
      }
      if (Buffer9.isBuffer(val)) {
        if (val.length === 0) {
          return -1;
        }
        return arrayIndexOf(buffer, val, byteOffset, encoding, dir);
      } else if (typeof val === "number") {
        val = val & 255;
        if (typeof Uint8Array.prototype.indexOf === "function") {
          if (dir) {
            return Uint8Array.prototype.indexOf.call(buffer, val, byteOffset);
          } else {
            return Uint8Array.prototype.lastIndexOf.call(buffer, val, byteOffset);
          }
        }
        return arrayIndexOf(buffer, [val], byteOffset, encoding, dir);
      }
      throw new TypeError("val must be string, number or Buffer");
    }
    function arrayIndexOf(arr, val, byteOffset, encoding, dir) {
      let indexSize = 1;
      let arrLength = arr.length;
      let valLength = val.length;
      if (encoding !== void 0) {
        encoding = String(encoding).toLowerCase();
        if (encoding === "ucs2" || encoding === "ucs-2" || encoding === "utf16le" || encoding === "utf-16le") {
          if (arr.length < 2 || val.length < 2) {
            return -1;
          }
          indexSize = 2;
          arrLength /= 2;
          valLength /= 2;
          byteOffset /= 2;
        }
      }
      function read(buf, i2) {
        if (indexSize === 1) {
          return buf[i2];
        } else {
          return buf.readUInt16BE(i2 * indexSize);
        }
      }
      let i;
      if (dir) {
        let foundIndex = -1;
        for (i = byteOffset; i < arrLength; i++) {
          if (read(arr, i) === read(val, foundIndex === -1 ? 0 : i - foundIndex)) {
            if (foundIndex === -1) foundIndex = i;
            if (i - foundIndex + 1 === valLength) return foundIndex * indexSize;
          } else {
            if (foundIndex !== -1) i -= i - foundIndex;
            foundIndex = -1;
          }
        }
      } else {
        if (byteOffset + valLength > arrLength) byteOffset = arrLength - valLength;
        for (i = byteOffset; i >= 0; i--) {
          let found = true;
          for (let j = 0; j < valLength; j++) {
            if (read(arr, i + j) !== read(val, j)) {
              found = false;
              break;
            }
          }
          if (found) return i;
        }
      }
      return -1;
    }
    Buffer9.prototype.includes = function includes(val, byteOffset, encoding) {
      return this.indexOf(val, byteOffset, encoding) !== -1;
    };
    Buffer9.prototype.indexOf = function indexOf(val, byteOffset, encoding) {
      return bidirectionalIndexOf(this, val, byteOffset, encoding, true);
    };
    Buffer9.prototype.lastIndexOf = function lastIndexOf(val, byteOffset, encoding) {
      return bidirectionalIndexOf(this, val, byteOffset, encoding, false);
    };
    function hexWrite(buf, string, offset, length) {
      offset = Number(offset) || 0;
      const remaining = buf.length - offset;
      if (!length) {
        length = remaining;
      } else {
        length = Number(length);
        if (length > remaining) {
          length = remaining;
        }
      }
      const strLen = string.length;
      if (length > strLen / 2) {
        length = strLen / 2;
      }
      let i;
      for (i = 0; i < length; ++i) {
        const parsed = parseInt(string.substr(i * 2, 2), 16);
        if (numberIsNaN(parsed)) return i;
        buf[offset + i] = parsed;
      }
      return i;
    }
    function utf8Write(buf, string, offset, length) {
      return blitBuffer(utf8ToBytes(string, buf.length - offset), buf, offset, length);
    }
    function asciiWrite(buf, string, offset, length) {
      return blitBuffer(asciiToBytes(string), buf, offset, length);
    }
    function base64Write(buf, string, offset, length) {
      return blitBuffer(base64ToBytes(string), buf, offset, length);
    }
    function ucs2Write(buf, string, offset, length) {
      return blitBuffer(utf16leToBytes(string, buf.length - offset), buf, offset, length);
    }
    Buffer9.prototype.write = function write(string, offset, length, encoding) {
      if (offset === void 0) {
        encoding = "utf8";
        length = this.length;
        offset = 0;
      } else if (length === void 0 && typeof offset === "string") {
        encoding = offset;
        length = this.length;
        offset = 0;
      } else if (isFinite(offset)) {
        offset = offset >>> 0;
        if (isFinite(length)) {
          length = length >>> 0;
          if (encoding === void 0) encoding = "utf8";
        } else {
          encoding = length;
          length = void 0;
        }
      } else {
        throw new Error(
          "Buffer.write(string, encoding, offset[, length]) is no longer supported"
        );
      }
      const remaining = this.length - offset;
      if (length === void 0 || length > remaining) length = remaining;
      if (string.length > 0 && (length < 0 || offset < 0) || offset > this.length) {
        throw new RangeError("Attempt to write outside buffer bounds");
      }
      if (!encoding) encoding = "utf8";
      let loweredCase = false;
      for (; ; ) {
        switch (encoding) {
          case "hex":
            return hexWrite(this, string, offset, length);
          case "utf8":
          case "utf-8":
            return utf8Write(this, string, offset, length);
          case "ascii":
          case "latin1":
          case "binary":
            return asciiWrite(this, string, offset, length);
          case "base64":
            return base64Write(this, string, offset, length);
          case "ucs2":
          case "ucs-2":
          case "utf16le":
          case "utf-16le":
            return ucs2Write(this, string, offset, length);
          default:
            if (loweredCase) throw new TypeError("Unknown encoding: " + encoding);
            encoding = ("" + encoding).toLowerCase();
            loweredCase = true;
        }
      }
    };
    Buffer9.prototype.toJSON = function toJSON() {
      return {
        type: "Buffer",
        data: Array.prototype.slice.call(this._arr || this, 0)
      };
    };
    function base64Slice(buf, start, end) {
      if (start === 0 && end === buf.length) {
        return base64.fromByteArray(buf);
      } else {
        return base64.fromByteArray(buf.slice(start, end));
      }
    }
    function utf8Slice(buf, start, end) {
      end = Math.min(buf.length, end);
      const res = [];
      let i = start;
      while (i < end) {
        const firstByte = buf[i];
        let codePoint = null;
        let bytesPerSequence = firstByte > 239 ? 4 : firstByte > 223 ? 3 : firstByte > 191 ? 2 : 1;
        if (i + bytesPerSequence <= end) {
          let secondByte, thirdByte, fourthByte, tempCodePoint;
          switch (bytesPerSequence) {
            case 1:
              if (firstByte < 128) {
                codePoint = firstByte;
              }
              break;
            case 2:
              secondByte = buf[i + 1];
              if ((secondByte & 192) === 128) {
                tempCodePoint = (firstByte & 31) << 6 | secondByte & 63;
                if (tempCodePoint > 127) {
                  codePoint = tempCodePoint;
                }
              }
              break;
            case 3:
              secondByte = buf[i + 1];
              thirdByte = buf[i + 2];
              if ((secondByte & 192) === 128 && (thirdByte & 192) === 128) {
                tempCodePoint = (firstByte & 15) << 12 | (secondByte & 63) << 6 | thirdByte & 63;
                if (tempCodePoint > 2047 && (tempCodePoint < 55296 || tempCodePoint > 57343)) {
                  codePoint = tempCodePoint;
                }
              }
              break;
            case 4:
              secondByte = buf[i + 1];
              thirdByte = buf[i + 2];
              fourthByte = buf[i + 3];
              if ((secondByte & 192) === 128 && (thirdByte & 192) === 128 && (fourthByte & 192) === 128) {
                tempCodePoint = (firstByte & 15) << 18 | (secondByte & 63) << 12 | (thirdByte & 63) << 6 | fourthByte & 63;
                if (tempCodePoint > 65535 && tempCodePoint < 1114112) {
                  codePoint = tempCodePoint;
                }
              }
          }
        }
        if (codePoint === null) {
          codePoint = 65533;
          bytesPerSequence = 1;
        } else if (codePoint > 65535) {
          codePoint -= 65536;
          res.push(codePoint >>> 10 & 1023 | 55296);
          codePoint = 56320 | codePoint & 1023;
        }
        res.push(codePoint);
        i += bytesPerSequence;
      }
      return decodeCodePointsArray(res);
    }
    var MAX_ARGUMENTS_LENGTH = 4096;
    function decodeCodePointsArray(codePoints) {
      const len = codePoints.length;
      if (len <= MAX_ARGUMENTS_LENGTH) {
        return String.fromCharCode.apply(String, codePoints);
      }
      let res = "";
      let i = 0;
      while (i < len) {
        res += String.fromCharCode.apply(
          String,
          codePoints.slice(i, i += MAX_ARGUMENTS_LENGTH)
        );
      }
      return res;
    }
    function asciiSlice(buf, start, end) {
      let ret = "";
      end = Math.min(buf.length, end);
      for (let i = start; i < end; ++i) {
        ret += String.fromCharCode(buf[i] & 127);
      }
      return ret;
    }
    function latin1Slice(buf, start, end) {
      let ret = "";
      end = Math.min(buf.length, end);
      for (let i = start; i < end; ++i) {
        ret += String.fromCharCode(buf[i]);
      }
      return ret;
    }
    function hexSlice(buf, start, end) {
      const len = buf.length;
      if (!start || start < 0) start = 0;
      if (!end || end < 0 || end > len) end = len;
      let out = "";
      for (let i = start; i < end; ++i) {
        out += hexSliceLookupTable[buf[i]];
      }
      return out;
    }
    function utf16leSlice(buf, start, end) {
      const bytes = buf.slice(start, end);
      let res = "";
      for (let i = 0; i < bytes.length - 1; i += 2) {
        res += String.fromCharCode(bytes[i] + bytes[i + 1] * 256);
      }
      return res;
    }
    Buffer9.prototype.slice = function slice(start, end) {
      const len = this.length;
      start = ~~start;
      end = end === void 0 ? len : ~~end;
      if (start < 0) {
        start += len;
        if (start < 0) start = 0;
      } else if (start > len) {
        start = len;
      }
      if (end < 0) {
        end += len;
        if (end < 0) end = 0;
      } else if (end > len) {
        end = len;
      }
      if (end < start) end = start;
      const newBuf = this.subarray(start, end);
      Object.setPrototypeOf(newBuf, Buffer9.prototype);
      return newBuf;
    };
    function checkOffset(offset, ext, length) {
      if (offset % 1 !== 0 || offset < 0) throw new RangeError("offset is not uint");
      if (offset + ext > length) throw new RangeError("Trying to access beyond buffer length");
    }
    Buffer9.prototype.readUintLE = Buffer9.prototype.readUIntLE = function readUIntLE(offset, byteLength2, noAssert) {
      offset = offset >>> 0;
      byteLength2 = byteLength2 >>> 0;
      if (!noAssert) checkOffset(offset, byteLength2, this.length);
      let val = this[offset];
      let mul = 1;
      let i = 0;
      while (++i < byteLength2 && (mul *= 256)) {
        val += this[offset + i] * mul;
      }
      return val;
    };
    Buffer9.prototype.readUintBE = Buffer9.prototype.readUIntBE = function readUIntBE(offset, byteLength2, noAssert) {
      offset = offset >>> 0;
      byteLength2 = byteLength2 >>> 0;
      if (!noAssert) {
        checkOffset(offset, byteLength2, this.length);
      }
      let val = this[offset + --byteLength2];
      let mul = 1;
      while (byteLength2 > 0 && (mul *= 256)) {
        val += this[offset + --byteLength2] * mul;
      }
      return val;
    };
    Buffer9.prototype.readUint8 = Buffer9.prototype.readUInt8 = function readUInt8(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 1, this.length);
      return this[offset];
    };
    Buffer9.prototype.readUint16LE = Buffer9.prototype.readUInt16LE = function readUInt16LE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 2, this.length);
      return this[offset] | this[offset + 1] << 8;
    };
    Buffer9.prototype.readUint16BE = Buffer9.prototype.readUInt16BE = function readUInt16BE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 2, this.length);
      return this[offset] << 8 | this[offset + 1];
    };
    Buffer9.prototype.readUint32LE = Buffer9.prototype.readUInt32LE = function readUInt32LE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 4, this.length);
      return (this[offset] | this[offset + 1] << 8 | this[offset + 2] << 16) + this[offset + 3] * 16777216;
    };
    Buffer9.prototype.readUint32BE = Buffer9.prototype.readUInt32BE = function readUInt32BE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 4, this.length);
      return this[offset] * 16777216 + (this[offset + 1] << 16 | this[offset + 2] << 8 | this[offset + 3]);
    };
    Buffer9.prototype.readBigUInt64LE = defineBigIntMethod(function readBigUInt64LE(offset) {
      offset = offset >>> 0;
      validateNumber(offset, "offset");
      const first = this[offset];
      const last = this[offset + 7];
      if (first === void 0 || last === void 0) {
        boundsError(offset, this.length - 8);
      }
      const lo = first + this[++offset] * 2 ** 8 + this[++offset] * 2 ** 16 + this[++offset] * 2 ** 24;
      const hi = this[++offset] + this[++offset] * 2 ** 8 + this[++offset] * 2 ** 16 + last * 2 ** 24;
      return BigInt(lo) + (BigInt(hi) << BigInt(32));
    });
    Buffer9.prototype.readBigUInt64BE = defineBigIntMethod(function readBigUInt64BE(offset) {
      offset = offset >>> 0;
      validateNumber(offset, "offset");
      const first = this[offset];
      const last = this[offset + 7];
      if (first === void 0 || last === void 0) {
        boundsError(offset, this.length - 8);
      }
      const hi = first * 2 ** 24 + this[++offset] * 2 ** 16 + this[++offset] * 2 ** 8 + this[++offset];
      const lo = this[++offset] * 2 ** 24 + this[++offset] * 2 ** 16 + this[++offset] * 2 ** 8 + last;
      return (BigInt(hi) << BigInt(32)) + BigInt(lo);
    });
    Buffer9.prototype.readIntLE = function readIntLE(offset, byteLength2, noAssert) {
      offset = offset >>> 0;
      byteLength2 = byteLength2 >>> 0;
      if (!noAssert) checkOffset(offset, byteLength2, this.length);
      let val = this[offset];
      let mul = 1;
      let i = 0;
      while (++i < byteLength2 && (mul *= 256)) {
        val += this[offset + i] * mul;
      }
      mul *= 128;
      if (val >= mul) val -= Math.pow(2, 8 * byteLength2);
      return val;
    };
    Buffer9.prototype.readIntBE = function readIntBE(offset, byteLength2, noAssert) {
      offset = offset >>> 0;
      byteLength2 = byteLength2 >>> 0;
      if (!noAssert) checkOffset(offset, byteLength2, this.length);
      let i = byteLength2;
      let mul = 1;
      let val = this[offset + --i];
      while (i > 0 && (mul *= 256)) {
        val += this[offset + --i] * mul;
      }
      mul *= 128;
      if (val >= mul) val -= Math.pow(2, 8 * byteLength2);
      return val;
    };
    Buffer9.prototype.readInt8 = function readInt8(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 1, this.length);
      if (!(this[offset] & 128)) return this[offset];
      return (255 - this[offset] + 1) * -1;
    };
    Buffer9.prototype.readInt16LE = function readInt16LE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 2, this.length);
      const val = this[offset] | this[offset + 1] << 8;
      return val & 32768 ? val | 4294901760 : val;
    };
    Buffer9.prototype.readInt16BE = function readInt16BE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 2, this.length);
      const val = this[offset + 1] | this[offset] << 8;
      return val & 32768 ? val | 4294901760 : val;
    };
    Buffer9.prototype.readInt32LE = function readInt32LE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 4, this.length);
      return this[offset] | this[offset + 1] << 8 | this[offset + 2] << 16 | this[offset + 3] << 24;
    };
    Buffer9.prototype.readInt32BE = function readInt32BE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 4, this.length);
      return this[offset] << 24 | this[offset + 1] << 16 | this[offset + 2] << 8 | this[offset + 3];
    };
    Buffer9.prototype.readBigInt64LE = defineBigIntMethod(function readBigInt64LE(offset) {
      offset = offset >>> 0;
      validateNumber(offset, "offset");
      const first = this[offset];
      const last = this[offset + 7];
      if (first === void 0 || last === void 0) {
        boundsError(offset, this.length - 8);
      }
      const val = this[offset + 4] + this[offset + 5] * 2 ** 8 + this[offset + 6] * 2 ** 16 + (last << 24);
      return (BigInt(val) << BigInt(32)) + BigInt(first + this[++offset] * 2 ** 8 + this[++offset] * 2 ** 16 + this[++offset] * 2 ** 24);
    });
    Buffer9.prototype.readBigInt64BE = defineBigIntMethod(function readBigInt64BE(offset) {
      offset = offset >>> 0;
      validateNumber(offset, "offset");
      const first = this[offset];
      const last = this[offset + 7];
      if (first === void 0 || last === void 0) {
        boundsError(offset, this.length - 8);
      }
      const val = (first << 24) + // Overflow
      this[++offset] * 2 ** 16 + this[++offset] * 2 ** 8 + this[++offset];
      return (BigInt(val) << BigInt(32)) + BigInt(this[++offset] * 2 ** 24 + this[++offset] * 2 ** 16 + this[++offset] * 2 ** 8 + last);
    });
    Buffer9.prototype.readFloatLE = function readFloatLE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 4, this.length);
      return ieee754.read(this, offset, true, 23, 4);
    };
    Buffer9.prototype.readFloatBE = function readFloatBE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 4, this.length);
      return ieee754.read(this, offset, false, 23, 4);
    };
    Buffer9.prototype.readDoubleLE = function readDoubleLE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 8, this.length);
      return ieee754.read(this, offset, true, 52, 8);
    };
    Buffer9.prototype.readDoubleBE = function readDoubleBE(offset, noAssert) {
      offset = offset >>> 0;
      if (!noAssert) checkOffset(offset, 8, this.length);
      return ieee754.read(this, offset, false, 52, 8);
    };
    function checkInt(buf, value, offset, ext, max, min) {
      if (!Buffer9.isBuffer(buf)) throw new TypeError('"buffer" argument must be a Buffer instance');
      if (value > max || value < min) throw new RangeError('"value" argument is out of bounds');
      if (offset + ext > buf.length) throw new RangeError("Index out of range");
    }
    Buffer9.prototype.writeUintLE = Buffer9.prototype.writeUIntLE = function writeUIntLE(value, offset, byteLength2, noAssert) {
      value = +value;
      offset = offset >>> 0;
      byteLength2 = byteLength2 >>> 0;
      if (!noAssert) {
        const maxBytes = Math.pow(2, 8 * byteLength2) - 1;
        checkInt(this, value, offset, byteLength2, maxBytes, 0);
      }
      let mul = 1;
      let i = 0;
      this[offset] = value & 255;
      while (++i < byteLength2 && (mul *= 256)) {
        this[offset + i] = value / mul & 255;
      }
      return offset + byteLength2;
    };
    Buffer9.prototype.writeUintBE = Buffer9.prototype.writeUIntBE = function writeUIntBE(value, offset, byteLength2, noAssert) {
      value = +value;
      offset = offset >>> 0;
      byteLength2 = byteLength2 >>> 0;
      if (!noAssert) {
        const maxBytes = Math.pow(2, 8 * byteLength2) - 1;
        checkInt(this, value, offset, byteLength2, maxBytes, 0);
      }
      let i = byteLength2 - 1;
      let mul = 1;
      this[offset + i] = value & 255;
      while (--i >= 0 && (mul *= 256)) {
        this[offset + i] = value / mul & 255;
      }
      return offset + byteLength2;
    };
    Buffer9.prototype.writeUint8 = Buffer9.prototype.writeUInt8 = function writeUInt8(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 1, 255, 0);
      this[offset] = value & 255;
      return offset + 1;
    };
    Buffer9.prototype.writeUint16LE = Buffer9.prototype.writeUInt16LE = function writeUInt16LE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 2, 65535, 0);
      this[offset] = value & 255;
      this[offset + 1] = value >>> 8;
      return offset + 2;
    };
    Buffer9.prototype.writeUint16BE = Buffer9.prototype.writeUInt16BE = function writeUInt16BE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 2, 65535, 0);
      this[offset] = value >>> 8;
      this[offset + 1] = value & 255;
      return offset + 2;
    };
    Buffer9.prototype.writeUint32LE = Buffer9.prototype.writeUInt32LE = function writeUInt32LE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 4, 4294967295, 0);
      this[offset + 3] = value >>> 24;
      this[offset + 2] = value >>> 16;
      this[offset + 1] = value >>> 8;
      this[offset] = value & 255;
      return offset + 4;
    };
    Buffer9.prototype.writeUint32BE = Buffer9.prototype.writeUInt32BE = function writeUInt32BE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 4, 4294967295, 0);
      this[offset] = value >>> 24;
      this[offset + 1] = value >>> 16;
      this[offset + 2] = value >>> 8;
      this[offset + 3] = value & 255;
      return offset + 4;
    };
    function wrtBigUInt64LE(buf, value, offset, min, max) {
      checkIntBI(value, min, max, buf, offset, 7);
      let lo = Number(value & BigInt(4294967295));
      buf[offset++] = lo;
      lo = lo >> 8;
      buf[offset++] = lo;
      lo = lo >> 8;
      buf[offset++] = lo;
      lo = lo >> 8;
      buf[offset++] = lo;
      let hi = Number(value >> BigInt(32) & BigInt(4294967295));
      buf[offset++] = hi;
      hi = hi >> 8;
      buf[offset++] = hi;
      hi = hi >> 8;
      buf[offset++] = hi;
      hi = hi >> 8;
      buf[offset++] = hi;
      return offset;
    }
    function wrtBigUInt64BE(buf, value, offset, min, max) {
      checkIntBI(value, min, max, buf, offset, 7);
      let lo = Number(value & BigInt(4294967295));
      buf[offset + 7] = lo;
      lo = lo >> 8;
      buf[offset + 6] = lo;
      lo = lo >> 8;
      buf[offset + 5] = lo;
      lo = lo >> 8;
      buf[offset + 4] = lo;
      let hi = Number(value >> BigInt(32) & BigInt(4294967295));
      buf[offset + 3] = hi;
      hi = hi >> 8;
      buf[offset + 2] = hi;
      hi = hi >> 8;
      buf[offset + 1] = hi;
      hi = hi >> 8;
      buf[offset] = hi;
      return offset + 8;
    }
    Buffer9.prototype.writeBigUInt64LE = defineBigIntMethod(function writeBigUInt64LE(value, offset = 0) {
      return wrtBigUInt64LE(this, value, offset, BigInt(0), BigInt("0xffffffffffffffff"));
    });
    Buffer9.prototype.writeBigUInt64BE = defineBigIntMethod(function writeBigUInt64BE(value, offset = 0) {
      return wrtBigUInt64BE(this, value, offset, BigInt(0), BigInt("0xffffffffffffffff"));
    });
    Buffer9.prototype.writeIntLE = function writeIntLE(value, offset, byteLength2, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) {
        const limit = Math.pow(2, 8 * byteLength2 - 1);
        checkInt(this, value, offset, byteLength2, limit - 1, -limit);
      }
      let i = 0;
      let mul = 1;
      let sub = 0;
      this[offset] = value & 255;
      while (++i < byteLength2 && (mul *= 256)) {
        if (value < 0 && sub === 0 && this[offset + i - 1] !== 0) {
          sub = 1;
        }
        this[offset + i] = (value / mul >> 0) - sub & 255;
      }
      return offset + byteLength2;
    };
    Buffer9.prototype.writeIntBE = function writeIntBE(value, offset, byteLength2, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) {
        const limit = Math.pow(2, 8 * byteLength2 - 1);
        checkInt(this, value, offset, byteLength2, limit - 1, -limit);
      }
      let i = byteLength2 - 1;
      let mul = 1;
      let sub = 0;
      this[offset + i] = value & 255;
      while (--i >= 0 && (mul *= 256)) {
        if (value < 0 && sub === 0 && this[offset + i + 1] !== 0) {
          sub = 1;
        }
        this[offset + i] = (value / mul >> 0) - sub & 255;
      }
      return offset + byteLength2;
    };
    Buffer9.prototype.writeInt8 = function writeInt8(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 1, 127, -128);
      if (value < 0) value = 255 + value + 1;
      this[offset] = value & 255;
      return offset + 1;
    };
    Buffer9.prototype.writeInt16LE = function writeInt16LE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 2, 32767, -32768);
      this[offset] = value & 255;
      this[offset + 1] = value >>> 8;
      return offset + 2;
    };
    Buffer9.prototype.writeInt16BE = function writeInt16BE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 2, 32767, -32768);
      this[offset] = value >>> 8;
      this[offset + 1] = value & 255;
      return offset + 2;
    };
    Buffer9.prototype.writeInt32LE = function writeInt32LE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 4, 2147483647, -2147483648);
      this[offset] = value & 255;
      this[offset + 1] = value >>> 8;
      this[offset + 2] = value >>> 16;
      this[offset + 3] = value >>> 24;
      return offset + 4;
    };
    Buffer9.prototype.writeInt32BE = function writeInt32BE(value, offset, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) checkInt(this, value, offset, 4, 2147483647, -2147483648);
      if (value < 0) value = 4294967295 + value + 1;
      this[offset] = value >>> 24;
      this[offset + 1] = value >>> 16;
      this[offset + 2] = value >>> 8;
      this[offset + 3] = value & 255;
      return offset + 4;
    };
    Buffer9.prototype.writeBigInt64LE = defineBigIntMethod(function writeBigInt64LE(value, offset = 0) {
      return wrtBigUInt64LE(this, value, offset, -BigInt("0x8000000000000000"), BigInt("0x7fffffffffffffff"));
    });
    Buffer9.prototype.writeBigInt64BE = defineBigIntMethod(function writeBigInt64BE(value, offset = 0) {
      return wrtBigUInt64BE(this, value, offset, -BigInt("0x8000000000000000"), BigInt("0x7fffffffffffffff"));
    });
    function checkIEEE754(buf, value, offset, ext, max, min) {
      if (offset + ext > buf.length) throw new RangeError("Index out of range");
      if (offset < 0) throw new RangeError("Index out of range");
    }
    function writeFloat(buf, value, offset, littleEndian, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) {
        checkIEEE754(buf, value, offset, 4, 34028234663852886e22, -34028234663852886e22);
      }
      ieee754.write(buf, value, offset, littleEndian, 23, 4);
      return offset + 4;
    }
    Buffer9.prototype.writeFloatLE = function writeFloatLE(value, offset, noAssert) {
      return writeFloat(this, value, offset, true, noAssert);
    };
    Buffer9.prototype.writeFloatBE = function writeFloatBE(value, offset, noAssert) {
      return writeFloat(this, value, offset, false, noAssert);
    };
    function writeDouble(buf, value, offset, littleEndian, noAssert) {
      value = +value;
      offset = offset >>> 0;
      if (!noAssert) {
        checkIEEE754(buf, value, offset, 8, 17976931348623157e292, -17976931348623157e292);
      }
      ieee754.write(buf, value, offset, littleEndian, 52, 8);
      return offset + 8;
    }
    Buffer9.prototype.writeDoubleLE = function writeDoubleLE(value, offset, noAssert) {
      return writeDouble(this, value, offset, true, noAssert);
    };
    Buffer9.prototype.writeDoubleBE = function writeDoubleBE(value, offset, noAssert) {
      return writeDouble(this, value, offset, false, noAssert);
    };
    Buffer9.prototype.copy = function copy(target, targetStart, start, end) {
      if (!Buffer9.isBuffer(target)) throw new TypeError("argument should be a Buffer");
      if (!start) start = 0;
      if (!end && end !== 0) end = this.length;
      if (targetStart >= target.length) targetStart = target.length;
      if (!targetStart) targetStart = 0;
      if (end > 0 && end < start) end = start;
      if (end === start) return 0;
      if (target.length === 0 || this.length === 0) return 0;
      if (targetStart < 0) {
        throw new RangeError("targetStart out of bounds");
      }
      if (start < 0 || start >= this.length) throw new RangeError("Index out of range");
      if (end < 0) throw new RangeError("sourceEnd out of bounds");
      if (end > this.length) end = this.length;
      if (target.length - targetStart < end - start) {
        end = target.length - targetStart + start;
      }
      const len = end - start;
      if (this === target && typeof Uint8Array.prototype.copyWithin === "function") {
        this.copyWithin(targetStart, start, end);
      } else {
        Uint8Array.prototype.set.call(
          target,
          this.subarray(start, end),
          targetStart
        );
      }
      return len;
    };
    Buffer9.prototype.fill = function fill(val, start, end, encoding) {
      if (typeof val === "string") {
        if (typeof start === "string") {
          encoding = start;
          start = 0;
          end = this.length;
        } else if (typeof end === "string") {
          encoding = end;
          end = this.length;
        }
        if (encoding !== void 0 && typeof encoding !== "string") {
          throw new TypeError("encoding must be a string");
        }
        if (typeof encoding === "string" && !Buffer9.isEncoding(encoding)) {
          throw new TypeError("Unknown encoding: " + encoding);
        }
        if (val.length === 1) {
          const code = val.charCodeAt(0);
          if (encoding === "utf8" && code < 128 || encoding === "latin1") {
            val = code;
          }
        }
      } else if (typeof val === "number") {
        val = val & 255;
      } else if (typeof val === "boolean") {
        val = Number(val);
      }
      if (start < 0 || this.length < start || this.length < end) {
        throw new RangeError("Out of range index");
      }
      if (end <= start) {
        return this;
      }
      start = start >>> 0;
      end = end === void 0 ? this.length : end >>> 0;
      if (!val) val = 0;
      let i;
      if (typeof val === "number") {
        for (i = start; i < end; ++i) {
          this[i] = val;
        }
      } else {
        const bytes = Buffer9.isBuffer(val) ? val : Buffer9.from(val, encoding);
        const len = bytes.length;
        if (len === 0) {
          throw new TypeError('The value "' + val + '" is invalid for argument "value"');
        }
        for (i = 0; i < end - start; ++i) {
          this[i + start] = bytes[i % len];
        }
      }
      return this;
    };
    var errors = {};
    function E(sym, getMessage, Base) {
      errors[sym] = class NodeError extends Base {
        constructor() {
          super();
          Object.defineProperty(this, "message", {
            value: getMessage.apply(this, arguments),
            writable: true,
            configurable: true
          });
          this.name = `${this.name} [${sym}]`;
          this.stack;
          delete this.name;
        }
        get code() {
          return sym;
        }
        set code(value) {
          Object.defineProperty(this, "code", {
            configurable: true,
            enumerable: true,
            value,
            writable: true
          });
        }
        toString() {
          return `${this.name} [${sym}]: ${this.message}`;
        }
      };
    }
    E(
      "ERR_BUFFER_OUT_OF_BOUNDS",
      function(name) {
        if (name) {
          return `${name} is outside of buffer bounds`;
        }
        return "Attempt to access memory outside buffer bounds";
      },
      RangeError
    );
    E(
      "ERR_INVALID_ARG_TYPE",
      function(name, actual) {
        return `The "${name}" argument must be of type number. Received type ${typeof actual}`;
      },
      TypeError
    );
    E(
      "ERR_OUT_OF_RANGE",
      function(str, range, input) {
        let msg = `The value of "${str}" is out of range.`;
        let received = input;
        if (Number.isInteger(input) && Math.abs(input) > 2 ** 32) {
          received = addNumericalSeparator(String(input));
        } else if (typeof input === "bigint") {
          received = String(input);
          if (input > BigInt(2) ** BigInt(32) || input < -(BigInt(2) ** BigInt(32))) {
            received = addNumericalSeparator(received);
          }
          received += "n";
        }
        msg += ` It must be ${range}. Received ${received}`;
        return msg;
      },
      RangeError
    );
    function addNumericalSeparator(val) {
      let res = "";
      let i = val.length;
      const start = val[0] === "-" ? 1 : 0;
      for (; i >= start + 4; i -= 3) {
        res = `_${val.slice(i - 3, i)}${res}`;
      }
      return `${val.slice(0, i)}${res}`;
    }
    function checkBounds(buf, offset, byteLength2) {
      validateNumber(offset, "offset");
      if (buf[offset] === void 0 || buf[offset + byteLength2] === void 0) {
        boundsError(offset, buf.length - (byteLength2 + 1));
      }
    }
    function checkIntBI(value, min, max, buf, offset, byteLength2) {
      if (value > max || value < min) {
        const n = typeof min === "bigint" ? "n" : "";
        let range;
        if (byteLength2 > 3) {
          if (min === 0 || min === BigInt(0)) {
            range = `>= 0${n} and < 2${n} ** ${(byteLength2 + 1) * 8}${n}`;
          } else {
            range = `>= -(2${n} ** ${(byteLength2 + 1) * 8 - 1}${n}) and < 2 ** ${(byteLength2 + 1) * 8 - 1}${n}`;
          }
        } else {
          range = `>= ${min}${n} and <= ${max}${n}`;
        }
        throw new errors.ERR_OUT_OF_RANGE("value", range, value);
      }
      checkBounds(buf, offset, byteLength2);
    }
    function validateNumber(value, name) {
      if (typeof value !== "number") {
        throw new errors.ERR_INVALID_ARG_TYPE(name, "number", value);
      }
    }
    function boundsError(value, length, type) {
      if (Math.floor(value) !== value) {
        validateNumber(value, type);
        throw new errors.ERR_OUT_OF_RANGE(type || "offset", "an integer", value);
      }
      if (length < 0) {
        throw new errors.ERR_BUFFER_OUT_OF_BOUNDS();
      }
      throw new errors.ERR_OUT_OF_RANGE(
        type || "offset",
        `>= ${type ? 1 : 0} and <= ${length}`,
        value
      );
    }
    var INVALID_BASE64_RE = /[^+/0-9A-Za-z-_]/g;
    function base64clean(str) {
      str = str.split("=")[0];
      str = str.trim().replace(INVALID_BASE64_RE, "");
      if (str.length < 2) return "";
      while (str.length % 4 !== 0) {
        str = str + "=";
      }
      return str;
    }
    function utf8ToBytes(string, units) {
      units = units || Infinity;
      let codePoint;
      const length = string.length;
      let leadSurrogate = null;
      const bytes = [];
      for (let i = 0; i < length; ++i) {
        codePoint = string.charCodeAt(i);
        if (codePoint > 55295 && codePoint < 57344) {
          if (!leadSurrogate) {
            if (codePoint > 56319) {
              if ((units -= 3) > -1) bytes.push(239, 191, 189);
              continue;
            } else if (i + 1 === length) {
              if ((units -= 3) > -1) bytes.push(239, 191, 189);
              continue;
            }
            leadSurrogate = codePoint;
            continue;
          }
          if (codePoint < 56320) {
            if ((units -= 3) > -1) bytes.push(239, 191, 189);
            leadSurrogate = codePoint;
            continue;
          }
          codePoint = (leadSurrogate - 55296 << 10 | codePoint - 56320) + 65536;
        } else if (leadSurrogate) {
          if ((units -= 3) > -1) bytes.push(239, 191, 189);
        }
        leadSurrogate = null;
        if (codePoint < 128) {
          if ((units -= 1) < 0) break;
          bytes.push(codePoint);
        } else if (codePoint < 2048) {
          if ((units -= 2) < 0) break;
          bytes.push(
            codePoint >> 6 | 192,
            codePoint & 63 | 128
          );
        } else if (codePoint < 65536) {
          if ((units -= 3) < 0) break;
          bytes.push(
            codePoint >> 12 | 224,
            codePoint >> 6 & 63 | 128,
            codePoint & 63 | 128
          );
        } else if (codePoint < 1114112) {
          if ((units -= 4) < 0) break;
          bytes.push(
            codePoint >> 18 | 240,
            codePoint >> 12 & 63 | 128,
            codePoint >> 6 & 63 | 128,
            codePoint & 63 | 128
          );
        } else {
          throw new Error("Invalid code point");
        }
      }
      return bytes;
    }
    function asciiToBytes(str) {
      const byteArray = [];
      for (let i = 0; i < str.length; ++i) {
        byteArray.push(str.charCodeAt(i) & 255);
      }
      return byteArray;
    }
    function utf16leToBytes(str, units) {
      let c, hi, lo;
      const byteArray = [];
      for (let i = 0; i < str.length; ++i) {
        if ((units -= 2) < 0) break;
        c = str.charCodeAt(i);
        hi = c >> 8;
        lo = c % 256;
        byteArray.push(lo);
        byteArray.push(hi);
      }
      return byteArray;
    }
    function base64ToBytes(str) {
      return base64.toByteArray(base64clean(str));
    }
    function blitBuffer(src, dst, offset, length) {
      let i;
      for (i = 0; i < length; ++i) {
        if (i + offset >= dst.length || i >= src.length) break;
        dst[i + offset] = src[i];
      }
      return i;
    }
    function isInstance(obj, type) {
      return obj instanceof type || obj != null && obj.constructor != null && obj.constructor.name != null && obj.constructor.name === type.name;
    }
    function numberIsNaN(obj) {
      return obj !== obj;
    }
    var hexSliceLookupTable = (function() {
      const alphabet = "0123456789abcdef";
      const table = new Array(256);
      for (let i = 0; i < 16; ++i) {
        const i16 = i * 16;
        for (let j = 0; j < 16; ++j) {
          table[i16 + j] = alphabet[i] + alphabet[j];
        }
      }
      return table;
    })();
    function defineBigIntMethod(fn) {
      return typeof BigInt === "undefined" ? BufferBigIntNotDefined : fn;
    }
    function BufferBigIntNotDefined() {
      throw new Error("BigInt not supported");
    }
  }
});

// src/vendors/Sub-Store/backend/src/utils/index.js
var IPV4_REGEX = /^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)(\.(?!$)|$)){4}$/;
var IPV6_REGEX = /^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
function isIPv4(ip) {
  return IPV4_REGEX.test(ip);
}
function isIPv6(ip) {
  return IPV6_REGEX.test(ip);
}
function isNotBlank(str) {
  return typeof str === "string" && str.trim().length > 0;
}
function getIfNotBlank(str, defaultValue) {
  return isNotBlank(str) ? str : defaultValue;
}
function isPresent(obj) {
  return typeof obj !== "undefined" && obj !== null;
}
function getIfPresent(obj, defaultValue) {
  return isPresent(obj) ? obj : defaultValue;
}
function getRandomInt(min, max) {
  min = Math.ceil(min);
  max = Math.floor(max);
  return Math.floor(Math.random() * (max - min + 1)) + min;
}
function getRandomPort(portString) {
  let portParts = portString.split(/[,;/]/);
  let randomPart = portParts[Math.floor(Math.random() * portParts.length)];
  if (randomPart.includes("-")) {
    let [min, max] = randomPart.split("-").map(Number);
    return getRandomInt(min, max);
  } else {
    return Number(randomPart);
  }
}
function isPlainObject(obj) {
  return obj !== null && typeof obj === "object" && [null, Object.prototype].includes(Object.getPrototypeOf(obj));
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/peggy/surge.js
import peggy from "peggy";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/ech-utils.js
var ECH_DNS_FIELD = "_dns";
var ECH_FORCE_QUERY_FIELD = "_force-query";
var ECH_SOCKOPT_FIELD = "_sockopt";
var DEFAULT_XRAY_ECH_DNS = "https://dns.alidns.com/dns-query";
function normalizeInlineEchConfigList(value) {
  if (typeof value !== "string") return void 0;
  const match = /^([A-Za-z0-9+/]+|[A-Za-z0-9_-]+)(={0,2})$/.exec(
    value.trim()
  );
  if (!match) return void 0;
  const [, config, padding] = match;
  const paddingLength = (4 - config.length % 4) % 4;
  if (paddingLength === 3 || padding && padding.length !== paddingLength) {
    return void 0;
  }
  return config.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(paddingLength);
}
function parseXrayEchConfigList(echConfigList) {
  if (!isNotBlank(echConfigList)) {
    return void 0;
  }
  if (!echConfigList.includes("://")) {
    return {
      type: "config",
      config: echConfigList
    };
  }
  const parts = echConfigList.split("+");
  if (parts.length === 1 && isNotBlank(parts[0])) {
    return {
      type: "dns",
      dns: parts[0]
    };
  }
  if (parts.length === 2 && isNotBlank(parts[0]) && isNotBlank(parts[1])) {
    return {
      type: "dns",
      queryServerName: parts[0],
      dns: parts[1]
    };
  }
  return void 0;
}
function isSupportedXrayEchConfigList(echConfigList) {
  return parseXrayEchConfigList(echConfigList) != null;
}
function isSupportedXrayEchForceQuery(forceQuery) {
  return ["none", "half", "full"].includes(forceQuery);
}
function isMihomoEchEnabled(value) {
  if (typeof value === "boolean") {
    return value;
  }
  return typeof value === "number" && Number.isInteger(value) && value !== 0;
}
function buildMihomoEchOptsFromXrayFields({
  echConfigList,
  echForceQuery,
  echSockopt
} = {}) {
  const parsedEchConfigList = parseXrayEchConfigList(echConfigList);
  if (!parsedEchConfigList) {
    return void 0;
  }
  const echOpts = {
    enable: true
  };
  if (parsedEchConfigList.type === "config") {
    echOpts.config = parsedEchConfigList.config;
  } else {
    echOpts[ECH_DNS_FIELD] = parsedEchConfigList.dns;
    if (parsedEchConfigList.queryServerName) {
      echOpts["query-server-name"] = parsedEchConfigList.queryServerName;
    }
  }
  if (isSupportedXrayEchForceQuery(echForceQuery)) {
    echOpts[ECH_FORCE_QUERY_FIELD] = echForceQuery;
  }
  if (isPlainObject(echSockopt)) {
    echOpts[ECH_SOCKOPT_FIELD] = echSockopt;
  }
  return echOpts;
}
function buildXrayEchFieldsFromMihomo(echOpts, fallbackEchConfigList, { dnsFieldPath = "ech-opts._dns", warnDefaultDns } = {}) {
  const fields = {};
  if (isPlainObject(echOpts)) {
    if (!isMihomoEchEnabled(echOpts.enable)) {
      return fields;
    }
    const queryServerName = echOpts["query-server-name"];
    if (isNotBlank(echOpts.config)) {
      fields.echConfigList = echOpts.config;
    } else if (isNotBlank(echOpts[ECH_DNS_FIELD])) {
      fields.echConfigList = isNotBlank(queryServerName) ? `${queryServerName}+${echOpts[ECH_DNS_FIELD]}` : echOpts[ECH_DNS_FIELD];
    } else if (isNotBlank(queryServerName)) {
      fields.echConfigList = `${queryServerName}+${DEFAULT_XRAY_ECH_DNS}`;
      warnDefaultDns?.({
        defaultDns: DEFAULT_XRAY_ECH_DNS,
        dnsFieldPath,
        queryServerName
      });
    }
    if (fields.echConfigList && isSupportedXrayEchForceQuery(echOpts[ECH_FORCE_QUERY_FIELD])) {
      fields.echForceQuery = echOpts[ECH_FORCE_QUERY_FIELD];
    }
    if (fields.echConfigList && isPlainObject(echOpts[ECH_SOCKOPT_FIELD])) {
      fields.echSockopt = echOpts[ECH_SOCKOPT_FIELD];
    }
    return fields;
  }
  if (isNotBlank(fallbackEchConfigList)) {
    fields.echConfigList = fallbackEchConfigList;
  }
  return fields;
}
function buildXrayEchConfigListFromMihomo(echOpts, fallbackEchConfigList, options) {
  return buildXrayEchFieldsFromMihomo(echOpts, fallbackEchConfigList, options).echConfigList;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/surge-xhttp.js
import _ from "lodash";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/xhttp-utils.js
function parseNormalizedXhttpRangeBounds(value, { allowZeroLowerBound = true, allowZeroUpperBound = true } = {}) {
  if (typeof value !== "string" && typeof value !== "number") {
    return void 0;
  }
  const parseUnsignedIntegerToken = (token) => {
    const normalizedToken = token.trim();
    if (!/^\+?\d+$/.test(normalizedToken)) {
      return void 0;
    }
    const parsedInteger = parseInt(normalizedToken, 10);
    return Number.isSafeInteger(parsedInteger) ? parsedInteger : void 0;
  };
  const normalizedValue = `${value}`.trim();
  const rangeParts = normalizedValue.split("-");
  const minimumAllowedLowerBound = allowZeroLowerBound ? 0 : 1;
  const minimumAllowedUpperBound = allowZeroUpperBound ? 0 : 1;
  if (rangeParts.length === 1) {
    const normalizedInteger = parseUnsignedIntegerToken(rangeParts[0]);
    const minimumAllowedValue = Math.max(
      minimumAllowedLowerBound,
      minimumAllowedUpperBound
    );
    return normalizedInteger >= minimumAllowedValue ? {
      lowerBound: normalizedInteger,
      upperBound: normalizedInteger
    } : void 0;
  }
  if (rangeParts.length !== 2) {
    return void 0;
  }
  const lowerBound = parseUnsignedIntegerToken(rangeParts[0]);
  const upperBound = parseUnsignedIntegerToken(rangeParts[1]);
  if (lowerBound == null || upperBound == null) {
    return void 0;
  }
  return lowerBound >= minimumAllowedLowerBound && upperBound >= minimumAllowedUpperBound && upperBound >= lowerBound ? {
    lowerBound,
    upperBound
  } : void 0;
}
function parseNormalizedXhttpPositiveRangeBounds(value) {
  return parseNormalizedXhttpRangeBounds(value, {
    allowZeroUpperBound: false
  });
}
function parseNormalizedXhttpStrictPositiveRangeBounds(value) {
  return parseNormalizedXhttpRangeBounds(value, {
    allowZeroLowerBound: false,
    allowZeroUpperBound: false
  });
}
function normalizeXhttpPositiveRange(value) {
  const normalizedBounds = parseNormalizedXhttpPositiveRangeBounds(value);
  if (!normalizedBounds) {
    return void 0;
  }
  const { lowerBound, upperBound } = normalizedBounds;
  return lowerBound === upperBound ? upperBound : `${lowerBound}-${upperBound}`;
}
function normalizeXhttpStrictPositiveRangeString(value) {
  const normalizedBounds = parseNormalizedXhttpStrictPositiveRangeBounds(value);
  if (!normalizedBounds) {
    return void 0;
  }
  const { lowerBound, upperBound } = normalizedBounds;
  return lowerBound === upperBound ? `${upperBound}` : `${lowerBound}-${upperBound}`;
}
function normalizeXhttpStrictPositiveRangeValue(value) {
  const normalizedBounds = parseNormalizedXhttpStrictPositiveRangeBounds(value);
  if (!normalizedBounds) {
    return void 0;
  }
  const { lowerBound, upperBound } = normalizedBounds;
  return lowerBound === upperBound ? upperBound : `${lowerBound}-${upperBound}`;
}
function normalizeXhttpNonNegativeRange(value) {
  const normalizedBounds = parseNormalizedXhttpRangeBounds(value);
  if (!normalizedBounds) {
    return void 0;
  }
  const { lowerBound, upperBound } = normalizedBounds;
  return lowerBound === upperBound ? upperBound : `${lowerBound}-${upperBound}`;
}
function normalizeXhttpIntegerValue(value, { allowNegative = true } = {}) {
  if (typeof value === "number" && Number.isFinite(value) && Number.isSafeInteger(value)) {
    if (!allowNegative && value < 0) {
      return void 0;
    }
    return value;
  }
  if (typeof value !== "string") {
    return void 0;
  }
  const normalizedValue = value.trim();
  const integerPattern = allowNegative ? /^[+-]?\d+$/ : /^\+?\d+$/;
  if (!integerPattern.test(normalizedValue)) {
    return void 0;
  }
  const parsedInteger = parseInt(normalizedValue, 10);
  if (!Number.isSafeInteger(parsedInteger)) {
    return void 0;
  }
  if (!allowNegative && parsedInteger < 0) {
    return void 0;
  }
  return parsedInteger;
}
function normalizeXhttpReceiveWindow(value) {
  const bytes = normalizeXhttpIntegerValue(value, { allowNegative: false });
  return bytes != null && bytes <= 2147483647 ? bytes : void 0;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/surge-xhttp.js
var SURGE_XHTTP_FIELDS = {
  path: "path",
  host: "host",
  mode: "mode",
  "padding-bytes": "x-padding-bytes",
  "padding-obfs": "x-padding-obfs-mode",
  "padding-key": "x-padding-key",
  "padding-header": "x-padding-header",
  "padding-placement": "x-padding-placement",
  "padding-method": "x-padding-method",
  "uplink-method": "uplink-http-method",
  "session-placement": "session-placement",
  "session-key": "session-key",
  "session-table": "session-table",
  "session-length": "session-length",
  "seq-placement": "seq-placement",
  "seq-key": "seq-key",
  "uplink-data-placement": "uplink-data-placement",
  "uplink-data-key": "uplink-data-key",
  "uplink-chunk-size": "uplink-chunk-size",
  "no-grpc-header": "no-grpc-header",
  "max-each-post-bytes": "sc-max-each-post-bytes",
  "min-posts-interval": "sc-min-posts-interval-ms",
  "xmux-max-concurrency": "reuse-settings.max-concurrency",
  "xmux-max-connections": "reuse-settings.max-connections",
  "xmux-max-reuse-times": "reuse-settings.c-max-reuse-times",
  "xmux-max-request-times": "reuse-settings.h-max-request-times",
  "xmux-max-reusable-secs": "reuse-settings.h-max-reusable-secs",
  "xmux-keep-alive": "reuse-settings.h-keep-alive-period"
};
function setSurgeXhttpOption(opts, key, rawValue) {
  if (!Object.prototype.hasOwnProperty.call(SURGE_XHTTP_FIELDS, key)) return;
  const field = SURGE_XHTTP_FIELDS[key];
  let value = rawValue;
  switch (key) {
    case "padding-obfs":
    case "no-grpc-header":
      if (rawValue !== "true" && rawValue !== "false") return;
      value = rawValue === "true";
      break;
    case "uplink-chunk-size":
      value = normalizeXhttpNonNegativeRange(rawValue) ?? rawValue;
      break;
    case "max-each-post-bytes":
      value = normalizeXhttpStrictPositiveRangeValue(rawValue) ?? rawValue;
      break;
    case "min-posts-interval":
      value = normalizeXhttpPositiveRange(rawValue) ?? rawValue;
      break;
    case "xmux-keep-alive":
      value = normalizeXhttpIntegerValue(rawValue) ?? rawValue;
      break;
  }
  _.set(opts, field, value);
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/peggy/surge.js
var grammars = String.raw`
// global initializer
{{
    function $set(obj, path, value) {
      if (Object(obj) !== obj) return obj;
      if (!Array.isArray(path)) path = path.toString().match(/[^.[\]]+/g) || [];
      path
        .slice(0, -1)
        .reduce((a, c, i) => (Object(a[c]) === a[c] ? a[c] : (a[c] = Math.abs(path[i + 1]) >> 0 === +path[i + 1] ? [] : {})), obj)[
        path[path.length - 1]
      ] = value;
      return obj;
    }
}}

// per-parser initializer
{
    const proxy = {};
    const obfs = {};
    const shadowTLS = {};
    const xhttpOpts = { mode: "auto" };
    let xhttpEnabled = false;
    let clientFingerprint;
    let echConfig;
    const $ = {};

    function handleWebsocket() {
        if (obfs.type === "ws") {
            proxy.network = "ws";
            $set(proxy, "ws-opts.path", obfs.path);
            $set(proxy, "ws-opts.headers", obfs['ws-headers']);
            if (obfs.httpUpgrade) $set(proxy, "ws-opts.v2ray-http-upgrade", true);
            if (proxy['ws-opts'] && proxy['ws-opts']['headers'] && proxy['ws-opts']['headers'].Host) {
                proxy['ws-opts']['headers'].Host = proxy['ws-opts']['headers'].Host.replace(/^"(.*)"$/, '$1')
            }
        }
    }
    function handleShadowTLS() {
        if (shadowTLS.password && !shadowTLS.version) {
            shadowTLS.version = 2;
        }
        if (shadowTLS.password) {
            if (shadowTLS.version < 2) {
                throw new Error("shadow-tls version " + shadowTLS.version + " is not supported");
            }
            proxy.plugin = "shadow-tls";
            proxy["plugin-opts"] = {
                host: shadowTLS.host,
                password: shadowTLS.password,
                version: shadowTLS.version,
            };
            if (proxy.alpn) {
                $set(proxy, "plugin-opts.alpn", proxy.alpn);
                delete proxy.alpn;
            }
        }
    }
    function stripQuotes(value) {
        const trimmed = value.trim();
        const quote = trimmed[0];
        if (
            (quote === '"' || quote === "'") &&
            trimmed[trimmed.length - 1] === quote
        ) {
            return trimmed.slice(1, -1);
        }

        return trimmed;
    }
    function isQuotedEscape(text, index) {
        return text[index] === "\\" &&
            (text[index + 1] === '"' || text[index + 1] === "\\");
    }
    function unescapeQuotedValue(value) {
        return value.replace(/\\(["\\])/g, "$1");
    }
    function supportsQuotedEscapes() {
        return proxy.type === "vless" || proxy.type === "h2-connect" || proxy.type === "snell";
    }
    function readQuotedHeaderKey(text, start) {
        const quote = text[start];
        const withEscapes = proxy.type === "vless" && quote === '"';
        let index = start + 1;
        let hasKey = false;

        while (index < text.length) {
            const char = text[index];
            if (withEscapes && isQuotedEscape(text, index)) {
                hasKey = true;
                index += 2;
                continue;
            }
            if (char === quote) {
                return hasKey ? index + 1 : -1;
            }

            hasKey = true;
            index++;
        }

        return -1;
    }
    function startsWithQuotedHeaderKey(text) {
        const trimmed = text.trim();
        if (trimmed[0] !== '"' && trimmed[0] !== "'") return false;

        const index = readQuotedHeaderKey(trimmed, 0);
        if (index === -1) return false;

        let cursor = index;
        while (cursor < trimmed.length && /\s/.test(trimmed[cursor])) cursor++;
        return trimmed[cursor] === ":";
    }
    function stripOuterHeadersQuotes(headers) {
        const trimmed = headers.trim();
        const quote = trimmed[0];

        if (
            (quote === '"' || quote === "'") &&
            trimmed[trimmed.length - 1] === quote &&
            !startsWithQuotedHeaderKey(trimmed)
        ) {
            return trimmed.slice(1, -1);
        }

        return trimmed;
    }
    function isHeaderKeyStart(text, start) {
        let index = start;
        while (index < text.length && /\s/.test(text[index])) index++;

        if (text[index] === '"' || text[index] === "'") {
            index = readQuotedHeaderKey(text, index);
            if (index === -1) return false;
        } else {
            const keyStart = index;
            while (
                index < text.length &&
                /[!#$%&'*+\-.^_|~0-9A-Za-z]/.test(text[index])
            )
                index++;
            if (index === keyStart) return false;
        }

        while (index < text.length && /\s/.test(text[index])) index++;
        return text[index] === ":";
    }
    function isOptionStart(text, start) {
        let index = start;
        while (index < text.length && /\s/.test(text[index])) index++;

        const keyStart = index;
        while (index < text.length && /[0-9A-Za-z-]/.test(text[index])) index++;
        if (index === keyStart) return false;

        while (index < text.length && /\s/.test(text[index])) index++;
        return text[index] === "=";
    }
    function isHeaderValueQuoteEnd(text, index, pairSeparator, allowCommaEnd, containerQuote) {
        let cursor = index + 1;
        while (cursor < text.length && /\s/.test(text[cursor])) cursor++;

        if (cursor >= text.length) return true;
        if (allowCommaEnd && text[cursor] === "," && isOptionStart(text, cursor + 1)) {
            return true;
        }
        if (text[cursor] === pairSeparator && isHeaderKeyStart(text, cursor + 1)) {
            return true;
        }
        if (containerQuote && text[cursor] === containerQuote) {
            let next = cursor + 1;
            while (next < text.length && /\s/.test(text[next])) next++;
            return next >= text.length || text[next] === ",";
        }

        return false;
    }
    function findHeaderSeparator(pair) {
        let quote = "";

        for (let index = 0; index < pair.length; index++) {
            const char = pair[index];

            if (quote) {
                if (char === quote) {
                    quote = "";
                }
                continue;
            }

            if (char === '"' || char === "'") {
                quote = char;
                continue;
            }

            if (char === ":") {
                return index;
            }
        }

        return -1;
    }
    function readUnquotedHeadersEnd(text, start, pairSeparator) {
        let index = start;
        let quote = "";
        let quoteRole = "";
        let seenSeparator = false;

        while (index < text.length) {
            const char = text[index];

            if (quote) {
                if (char === quote) {
                    if (
                        quoteRole === "key" ||
                        isHeaderValueQuoteEnd(text, index, pairSeparator, true)
                    ) {
                        quote = "";
                        quoteRole = "";
                    }
                }
                index++;
                continue;
            }

            if (char === '"' || char === "'") {
                quote = char;
                quoteRole = seenSeparator ? "value" : "key";
                index++;
                continue;
            }

            if (char === ":" && !seenSeparator) {
                seenSeparator = true;
                index++;
                continue;
            }

            if (char === pairSeparator && isHeaderKeyStart(text, index + 1)) {
                seenSeparator = false;
                index++;
                continue;
            }

            if (char === ",") break;
            index++;
        }

        return index;
    }
    function readQuotedHeadersEnd(text, start, pairSeparator) {
        const quote = text[start];
        const withEscapes = proxy.type === "vless";
        let index = start + 1;
        let innerQuote = "";
        let quoteRole = "";
        let seenSeparator = false;

        while (index < text.length) {
            const char = text[index];
            if (withEscapes && isQuotedEscape(text, index)) {
                index += 2;
                continue;
            }

            if (innerQuote) {
                if (char === innerQuote) {
                    if (
                        quoteRole === "key" ||
                        isHeaderValueQuoteEnd(text, index, pairSeparator, false, quote)
                    ) {
                        innerQuote = "";
                        quoteRole = "";
                    }
                }
                index++;
                continue;
            }

            if (char === quote) {
                let cursor = index + 1;
                while (cursor < text.length && /\s/.test(text[cursor])) cursor++;
                if (cursor >= text.length || text[cursor] === ",") {
                    return index + 1;
                }
            }

            if (char === '"' || char === "'") {
                innerQuote = char;
                quoteRole = seenSeparator ? "value" : "key";
                index++;
                continue;
            }

            if (char === ":" && !seenSeparator) {
                seenSeparator = true;
                index++;
                continue;
            }

            if (char === pairSeparator && isHeaderKeyStart(text, index + 1)) {
                seenSeparator = false;
                index++;
                continue;
            }
            index++;
        }

        return text.length;
    }
    function readHeadersEnd(text, start, pairSeparator) {
        let index = start;
        while (index < text.length && /\s/.test(text[index])) index++;

        if (
            (text[index] === '"' || text[index] === "'") &&
            !startsWithQuotedHeaderKey(text.slice(index))
        ) {
            return readQuotedHeadersEnd(text, index, pairSeparator);
        }

        return readUnquotedHeadersEnd(text, start, pairSeparator);
    }
    function splitHeaders(headers, pairSeparator, withEscapes) {
        const result = [];
        let start = 0;
        let quote = "";
        let quoteRole = "";
        let seenSeparator = false;

        for (let index = 0; index < headers.length; index++) {
            const char = headers[index];
            if (withEscapes && isQuotedEscape(headers, index)) {
                index++;
                continue;
            }

            if (quote) {
                if (char === quote) {
                    if (
                        quoteRole === "key" ||
                        isHeaderValueQuoteEnd(headers, index, pairSeparator, false)
                    ) {
                        quote = "";
                        quoteRole = "";
                    }
                }
                continue;
            }

            if (char === '"' || char === "'") {
                quote = char;
                quoteRole = seenSeparator ? "value" : "key";
                continue;
            }

            if (char === ":" && !seenSeparator) {
                seenSeparator = true;
                continue;
            }

            if (char === pairSeparator && isHeaderKeyStart(headers, index + 1)) {
                result.push(headers.slice(start, index));
                start = index + 1;
                seenSeparator = false;
            }
        }

        result.push(headers.slice(start));
        return result;
    }
    function parseHeaders(headers, pairSeparator) {
        const result = {};
        const trimmed = headers.trim();
        const content = stripOuterHeadersQuotes(trimmed);
        const withEscapes = proxy.type === "vless" && content !== trimmed;
        splitHeaders(content, pairSeparator, withEscapes).forEach((pair) => {
            const index = findHeaderSeparator(pair);
            if (index === -1) return;

            const key = stripQuotes(pair.slice(0, index));
            const value = stripQuotes(pair.slice(index + 1));

            if (key) {
                result[key] = withEscapes ? unescapeQuotedValue(value) : value;
            }
        });
        return result;
    }
    function normalizeVmessSecurity(security) {
        const normalized = String(security || "").trim().toLowerCase();
        const supported = ["aes-128-gcm", "chacha20-ietf-poly1305"];
        if (!supported.includes(normalized)) return "auto";
        return normalized === "chacha20-ietf-poly1305" ? "chacha20-poly1305" : normalized;
    }
    function parseAlpn(value) {
        return stripQuotes(value)
            .split(",")
            .map((item) => item.trim())
            .filter((item) => item !== "");
    }
}

start = (masque/anytls/shadowsocks/vmess/vless/trojan/h2_connect/https/http/snell/socks5/socks5_tls/tuic/tuic_v5/wireguard/hysteria2/ssh/trust_tunnel/direct/external) {
    if (
        ["auto", "none", "apple-26", "chromium-155"].includes(clientFingerprint) &&
        proxy.network !== "h3" &&
        (proxy.tls || proxy.type === "trojan")
    ) {
        proxy._surge_client_fingerprint = clientFingerprint;
        if (clientFingerprint === "apple-26") proxy["client-fingerprint"] = "ios";
        if (clientFingerprint === "chromium-155") proxy["client-fingerprint"] = "chrome";
    }
    if (
        echConfig !== undefined &&
        (proxy.tls || ["trojan", "tuic", "hysteria2"].includes(proxy.type))
    ) {
        if (proxy["reality-opts"]) error("ECH cannot be combined with REALITY");
        // Preserve malformed ECH for export validation so another parser cannot discard it.
        const config = options.normalizeInlineEchConfigList(echConfig) ?? echConfig;
        proxy["ech-opts"] = { enable: true, config };
    }
    return proxy;
}

shadowsocks = tag equals "ss" address (method/passwordk/obfs/obfs_host/obfs_uri/udp_relay/alpn/shadow_tls_version/shadow_tls_sni/shadow_tls_password/udp_port/proxy_policy_parameter/others)* {
    proxy.type = "ss";
    // handle obfs
    if (obfs.type == "http" || obfs.type === "tls") {
        proxy.plugin = "obfs";
        $set(proxy, "plugin-opts.mode", obfs.type);
        $set(proxy, "plugin-opts.host", obfs.host);
        $set(proxy, "plugin-opts.path", obfs.path);
    }
    handleShadowTLS();
}
vmess = tag equals "vmess" address (vmess_uuid/vmess_aead/ws/ws_http_upgrade/ws_path/ws_headers/vmess_method/tls/sni/cert_verify_name/alpn/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/udp_relay/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.type = "vmess";
    proxy.cipher = proxy.cipher || "auto";
    // Surfboard 与 Surge 默认不一致, 不管 Surfboard https://getsurfboard.com/docs/profile-format/proxy/external-proxy/vmess
    if (proxy.aead) {
        proxy.alterId = 0;
    } else {
        proxy.alterId = 1;
    }
    handleWebsocket();
    handleShadowTLS();
}
vless = tag equals vless_address (vless_username/vless_option/reality_option/ws/ws_http_upgrade/ws_path/ws_headers/grpc/grpc_service_name/grpc_mode/grpc_authority/xhttp/xhttp_headers/xhttp_option/tls/sni/cert_verify_name/alpn/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/udp_relay/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy["packet-encoding"] = "xudp";
    if (proxy["reality-opts"] && proxy["reality-opts"]["public-key"]) proxy.tls = true;
    if (xhttpEnabled) {
        proxy.network = "xhttp";
        proxy["xhttp-opts"] = xhttpOpts;
    } else {
        handleWebsocket();
    }
    handleShadowTLS();
}
vless_address = "vless" address { proxy.type = "vless"; }
trojan = tag equals "trojan" address (passwordk/ws/ws_http_upgrade/ws_path/ws_headers/tls/sni/cert_verify_name/alpn/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/udp_relay/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.type = "trojan";
    handleWebsocket();
    handleShadowTLS();
}
https = tag equals "https" address (username password)? (usernamek passwordk)? (headers/sni/cert_verify_name/alpn/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.type = "http";
    proxy.tls = true;
    handleShadowTLS();
}
h2_connect = tag equals h2_connect_address h2_credentials? (h2_credential/h2_headers/headers/max_streams/sni/cert_verify_name/alpn/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/udp_relay/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.tls = true;
    handleShadowTLS();
}
h2_connect_address = "h2-connect" address { proxy.type = "h2-connect"; }
h2_credentials = comma !([a-zA-Z0-9-]+ equals) user:quoted_value comma pass:quoted_value {
    proxy.username = user;
    proxy.password = pass;
}
h2_credential = comma key:("username"/"password") equals value:quoted_value { proxy[key] = value; }
// Keep nested single-quoted Surge header values in the shared header parser.
h2_headers = comma "headers" equals value:double_quoted_value &{
    return !/(?:^|;)\s*[^:;]+:\s*'.*?'\s*(?:;|$)/.test(value);
} {
    const entries = [];
    for (const pair of value.split(";")) {
        const separator = pair.indexOf(":");
        if (separator <= 0) continue;
        const key = pair.slice(0, separator).trim();
        if (key) entries.push([key, unescapeQuotedValue(pair.slice(separator + 1).trim())]);
    }
    proxy.headers = Object.fromEntries(entries);
}
http = tag equals "http" address (username password)? (usernamek passwordk)? (headers/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.type = "http";
    handleShadowTLS();
}
ssh = tag equals "ssh" address (username password)? (usernamek passwordk)? (server_fingerprint/idle_timeout/private_key/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.type = "ssh";
    handleShadowTLS();
}
snell = tag equals snell_address (snell_version/snell_mode/snell_psk/obfs/obfs_host/obfs_uri/udp_relay/udp_port/reuse/alpn/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    // handle obfs
    if (obfs.type == "http" || obfs.type === "tls") {
        $set(proxy, "obfs-opts.mode", obfs.type);
        $set(proxy, "obfs-opts.host", obfs.host);
        $set(proxy, "obfs-opts.path", obfs.path);
    }
    handleShadowTLS();
}
tuic = tag equals "tuic" address (alpn/token/tls_fingerprint/tls_verification/client_cert/ech_config/sni/cert_verify_name/shadow_tls_version/shadow_tls_sni/shadow_tls_password/port_hopping/port_hopping_interval/proxy_policy_parameter/others)* {
    proxy.type = "tuic";
    handleShadowTLS();
}
tuic_v5 = tag equals "tuic-v5" address (alpn/passwordk/uuidk/tls_fingerprint/tls_verification/client_cert/ech_config/sni/cert_verify_name/shadow_tls_version/shadow_tls_sni/shadow_tls_password/port_hopping/port_hopping_interval/proxy_policy_parameter/others)* {
    proxy.type = "tuic";
    proxy.version = 5;
    handleShadowTLS();
}
wireguard = tag equals "wireguard" (section_name/common_policy_parameter/proxy_only_parameter/ignored_policy_parameter)* {
    if (!proxy["section-name"]) error("WireGuard requires section-name");
    proxy.type = "wireguard-surge";
}
hysteria2 = tag equals "hysteria2" address (sni/cert_verify_name/alpn/tls_verification/client_cert/ech_config/passwordk/tls_fingerprint/download_bandwidth/shadow_tls_version/shadow_tls_sni/shadow_tls_password/port_hopping/port_hopping_interval/hysteria2_obfs_password/proxy_policy_parameter/others)* {
    proxy.type = "hysteria2";
    handleShadowTLS();
}
socks5 = tag equals "socks5" address (username password)? (usernamek passwordk)? (udp_relay/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.type = "socks5";
    handleShadowTLS();
}
socks5_tls = tag equals "socks5-tls" address (username password)? (usernamek passwordk)? (udp_relay/sni/cert_verify_name/alpn/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/shadow_tls_version/shadow_tls_sni/shadow_tls_password/proxy_policy_parameter/others)* {
    proxy.type = "socks5";
    proxy.tls = true;
    handleShadowTLS();
}
anytls = tag equals "anytls" address (passwordk/reuse/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/sni/cert_verify_name/alpn/proxy_policy_parameter/others)* {
    proxy.type = "anytls";
    proxy.tls = true;
}
trust_tunnel = tag equals "trust-tunnel" address (usernamek/passwordk/client_random_option/headers/max_streams/reuse/tls_fingerprint/client_fingerprint/tls_verification/client_cert/ech_config/sni/cert_verify_name/alpn/h3/proxy_policy_parameter/others)* {
    proxy.type = "trusttunnel";
    proxy.tls = true;
}
masque = tag equals "masque" address (usernamek/passwordk/port_hopping/port_hopping_interval/tls_fingerprint/tls_verification/client_cert/ech_config/sni/cert_verify_name/alpn/udp_relay/proxy_policy_parameter/others)* {
    proxy.type = "masque-surge";
    proxy.tls = true;
}

direct = tag equals "direct"i (common_policy_parameter/interface_parameter/udp_relay/ignored_policy_parameter)* {
    proxy.type = "direct";
}

external = tag equals "external" (external_exec/external_local_port/external_arg/external_address/udp_relay/proxy_policy_parameter/ignored_policy_parameter)* {
    proxy.type = "external";
    proxy.args = proxy.args || [];
    proxy.addresses = proxy.addresses || [];
}
external_exec = comma "exec" equals value:quoted_value { if (proxy.exec === undefined) proxy.exec = value; }
external_local_port = comma "local-port" equals value:quoted_value { if (proxy["local-port"] === undefined) proxy["local-port"] = value; }
external_arg = comma "args" equals value:quoted_value {
    proxy.args = proxy.args || [];
    proxy.args.push(value);
}
external_address = comma "addresses" equals value:quoted_value {
    proxy.addresses = proxy.addresses || [];
    proxy.addresses.push(value);
}

proxy_policy_parameter = common_policy_parameter / interface_parameter / proxy_only_parameter
common_policy_parameter = ip_version / hybrid / tfo / fast_open / tos / block_quic / test_url / test_timeout / test_udp
interface_parameter = interface / allow_other_interface / dns_follow_interface
proxy_only_parameter = no_error_alert / ecn / underlying_proxy
ignored_policy_parameter = comma [^=,]+ equals quoted_value

address = comma server:server comma port:port {
    proxy.server = server;
    proxy.port = port;
}

server = ip/domain

ip = & {
    const start = peg$currPos;
    let j = start;
    while (j < input.length) {
        if (input[j] === ",") break;
        j++;
    }
    peg$currPos = j;
    $.ip = input.substring(start, j).trim();
    return true;
} { return $.ip; }

domain = match:[0-9a-zA-z-_.]+ { 
    const domain = match.join(""); 
    if (/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]/.test(domain)) {
        return domain;
    }
}

port = digits:[0-9]+ { 
    const port = parseInt(digits.join(""), 10); 
    if (port >= 0 && port <= 65535) {
    	return port;
    }
}

port_hopping = comma "port-hopping" equals value:(
    '"' _ list:port_hopping_list _ '"' { return list; }
    / "'" _ list:port_hopping_list _ "'" { return list; }
    / port_hopping_list
) &(_ ("," / !.)) { proxy.ports = value.replace(/\s+/g, "").replace(/;/g, ","); }
port_hopping_list = $(port_hopping_range (_ [,;] _ port_hopping_range)*)
port_hopping_range = [0-9]+ ("-" [0-9]+)?
port_hopping_interval = comma "port-hopping-interval" equals match:$[0-9]+ { proxy["hop-interval"] = parseInt(match.trim()); }

username = & {
    let j = peg$currPos; 
    let start, end;
    let first = true;
    while (j < input.length) {
        if (input[j] === ',') {
            if (first) {
                start = j + 1;
                first = false;
            } else {
                end = j;
                break;
            }
        }
        j++;
    }
    const match = input.substring(start, end);
    if (match.indexOf("=") === -1) {
        $.username = match;
        peg$currPos = end;
        return true;
    }
} { proxy.username = $.username.trim().replace(/^"(.*?)"$/, '$1').replace(/^'(.*?)'$/, '$1'); }
password = comma match:[^,]+ { proxy.password = match.join("").replace(/^"(.*)"$/, '$1').replace(/^'(.*?)'$/, '$1'); }

tls = comma "tls" equals flag:bool { proxy.tls = flag; }
sni = comma "sni" equals match:[^,]+ { 
    const sni = match.join("").replace(/^"(.*)"$/, '$1');
    if (sni === "off") {
        proxy["disable-sni"] = true;
    } else {
        proxy.sni = sni;
    }
}
cert_verify_name = comma "server-cert-verify-name" equals match:[^,]+ { proxy["name-cert-verify"] = stripQuotes(match.join("")); }
tls_verification = comma "skip-cert-verify" equals flag:bool { proxy["skip-cert-verify"] = flag; }
tls_fingerprint = comma "server-cert-fingerprint-sha256" equals value:quoted_value { proxy["tls-fingerprint"] = value.trim(); }
client_fingerprint = comma "client-fingerprint" equals value:quoted_value { clientFingerprint = value.trim().toLowerCase(); }
client_cert = comma "client-cert" equals match:[^,]+ { proxy["keystore-client-cert"] = stripQuotes(match.join("")); }
ech_config = comma "ech-config" equals value:quoted_value { echConfig = value; }

snell_address = ("snell"i/"opensnell"i) address { proxy.type = "snell"; }
snell_psk = comma "psk" equals value:(
    text:double_quoted_value {
        const escaped = text.includes('\\"') || text.endsWith("\\\\");
        return escaped ? unescapeQuotedValue(text) : text;
    }
    / quoted_value
) { proxy.psk = value; }
snell_version = comma "version" equals match:$[0-9]+ { proxy.version = parseInt(match.trim()); }
snell_mode = comma "mode" equals match:[^,]+ {
    const mode = stripQuotes(match.join("")).trim().toLowerCase();
    if (mode) proxy.mode = mode;
}

usernamek = comma "username" equals match:[^,]+ { proxy.username = match.join("").replace(/^"(.*?)"$/, '$1').replace(/^'(.*?)'$/, '$1'); }
passwordk = comma "password" equals match:[^,]+ { proxy.password = match.join("").replace(/^"(.*?)"$/, '$1').replace(/^'(.*?)'$/, '$1'); }
vmess_uuid = comma "username" equals match:[^,]+ { proxy.uuid = match.join(""); }
vmess_aead = comma "vmess-aead" equals flag:bool { proxy.aead = flag; }
// shortcut: keep text IDs as given, convert them to UUIDv5 when a target requires it.
vless_username = comma "username" equals value:quoted_value { proxy.uuid = value.trim(); }
vless_option = comma key:("flow"/"encryption") equals value:quoted_value { proxy[key] = value.trim(); }
reality_option
    = comma "reality-mldsa65-verify" equals value:quoted_value { proxy._pqv = value.trim(); }
    / comma "reality-" key:("public-key"/"short-id") equals value:quoted_value { $set(proxy, "reality-opts." + key, value.trim()); }
client_random_option = comma key:("client-random-auth-key"/"client-random-prefix") equals value:$[^,]* { proxy[key] = stripQuotes(value); }

method = comma "encrypt-method" equals cipher:cipher {
    proxy.cipher = cipher;
}
vmess_method = comma "encrypt-method" equals cipher:$[^,]+ {
    proxy.cipher = normalizeVmessSecurity(cipher);
}
cipher = ("aes-128-cfb"/"aes-128-ctr"/"aes-128-gcm"/"aes-192-cfb"/"aes-192-ctr"/"aes-192-gcm"/"aes-256-cfb"/"aes-256-ctr"/"aes-256-gcm"/"bf-cfb"/"camellia-128-cfb"/"camellia-192-cfb"/"camellia-256-cfb"/"cast5-cfb"/"chacha20-ietf-poly1305"/"chacha20-ietf"/"chacha20-poly1305"/"chacha20"/"des-cfb"/"idea-cfb"/"none"/"rc2-cfb"/"rc4-md5"/"rc4"/"salsa20"/"seed-cfb"/"xchacha20-ietf-poly1305"/"2022-blake3-aes-128-gcm"/"2022-blake3-aes-256-gcm");

ws = comma "ws" equals flag:bool { if (flag) obfs.type = "ws"; }
ws_http_upgrade = comma "ws-http-upgrade" equals flag:bool { obfs.httpUpgrade = flag; }
ws_headers = comma "ws-headers" equals value:pipe_headers { obfs["ws-headers"] = value; }
pipe_headers = & {
    const start = peg$currPos;
    const index = readHeadersEnd(input, start, "|");

    $.headers = input.substring(start, index);
    peg$currPos = index;
    return $.headers.trim().length > 0;
} { return parseHeaders($.headers, "|"); }
ws_path = comma "ws-path" equals path:(vless_quoted_value / value:uri { return stripQuotes(value); }) { obfs.path = path; }
grpc = comma "grpc" equals flag:bool { if (flag) proxy.network = "grpc"; }
grpc_service_name = comma "grpc-service-name" equals value:quoted_value { $set(proxy, "grpc-opts.grpc-service-name", value.trim()); }
grpc_mode = comma "grpc-mode" equals value:quoted_value { $set(proxy, "grpc-opts._grpc-type", value.trim()); }
grpc_authority = comma "grpc-authority" equals value:quoted_value { $set(proxy, "grpc-opts._grpc-authority", value.trim()); }
xhttp = comma "xhttp" equals flag:bool { xhttpEnabled = flag; }
xhttp_headers = comma "xhttp-headers" equals value:pipe_headers {
    for (const key of Object.keys(value)) {
        if (/^host$/i.test(key)) delete value[key];
    }
    xhttpOpts.headers = value;
}
xhttp_option = comma "xhttp-" key:$[a-z0-9-]+ equals value:quoted_value {
    options.setSurgeXhttpOption(xhttpOpts, key, value.trim());
}
headers = comma "headers" equals & {
    const start = peg$currPos;
    const index = readHeadersEnd(input, start, ";");

    $.headers = input.substring(start, index);
    peg$currPos = index;
    return $.headers.trim().length > 0;
} { proxy.headers = parseHeaders($.headers, ";"); }

obfs = comma "obfs" equals type:("http"/"tls") { obfs.type = type; }
obfs_host = comma "obfs-host" equals match:[^,]+ { obfs.host = match.join("").replace(/^"(.*)"$/, '$1'); };
obfs_uri = comma "obfs-uri" equals path:uri { obfs.path = path }
uri = $[^,]+

udp_relay = comma "udp-relay" equals flag:policy_bool { proxy.udp = flag; }
fast_open = comma "fast-open" equals flag:policy_bool { proxy.tfo = flag; }
reuse = comma "reuse" equals flag:bool { proxy.reuse = flag; }
ecn = comma "ecn" equals mode:policy_toggle { if (mode !== undefined) proxy.ecn = mode; }
tfo = comma "tfo" equals flag:policy_bool { proxy.tfo = flag; }
ip_version = comma "ip-version" equals value:quoted_value { proxy["ip-version"] = value.trim(); }
section_name = comma "section-name" equals value:quoted_value { proxy["section-name"] = value.trim(); }
no_error_alert = comma "no-error-alert" equals value:quoted_value { proxy["no-error-alert"] = value.trim(); }
underlying_proxy = comma "underlying-proxy" equals value:quoted_value { proxy["underlying-proxy"] = value.trim(); }
download_bandwidth = comma "download-bandwidth" equals match:[^,]+ { proxy.down = match.join(""); }
test_url = comma "test-url" equals value:quoted_value { proxy["test-url"] = value.trim(); }
test_udp = comma "test-udp" equals value:quoted_value { proxy["test-udp"] = value.trim(); }
test_timeout = comma "test-timeout" equals value:quoted_value {
    const seconds = value.trim();
    if (/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(seconds)) proxy["test-timeout"] = Number(seconds);
}
max_streams = comma "max-streams" equals match:quoted_integer { proxy["max-streams"] = match; }
quoted_integer = '"' match:$[0-9]+ '"' { return parseInt(match.trim()); } / "'" match:$[0-9]+ "'" { return parseInt(match.trim()); } / match:$[0-9]+ { return parseInt(match.trim()); }
tos = comma "tos" equals value:quoted_value {
    const text = value.trim();
    proxy.tos = /^(?:\d+|0x[\da-f]+)$/i.test(text) ? Number(text) : text;
}
interface = comma "interface" equals value:quoted_value { proxy.interface = value.trim(); }
allow_other_interface = comma "allow-other-interface" equals flag:policy_bool { proxy["allow-other-interface"] = flag; }
dns_follow_interface = comma "dns-follow-interface" equals flag:policy_bool { proxy["dns-follow-interface"] = flag; }
hybrid = comma "hybrid" equals mode:policy_toggle { if (mode !== undefined) proxy.hybrid = mode; }
policy_bool = value:quoted_value &{ return /^(?:true|false)$/.test(value.trim()); } { return value.trim() === "true"; }
policy_toggle = value:quoted_value {
    const mode = value.trim();
    if (mode === "true" || mode === "false") return mode === "true";
    if (["auto", "on", "off"].includes(mode)) return mode;
}
idle_timeout = comma "idle-timeout" equals match:$[0-9]+ { proxy["idle-timeout"] = parseInt(match.trim()); }
private_key = comma "private-key" equals match:[^,]+ { proxy["keystore-private-key"] = stripQuotes(match.join("")); }
server_fingerprint = comma "server-fingerprint" equals match:[^,]+ { proxy["server-fingerprint"] = match.join("").replace(/^"(.*)"$/, '$1'); }
block_quic = comma "block-quic" equals value:quoted_value { proxy["block-quic"] = value.trim(); }
udp_port = comma "udp-port" equals match:$[0-9]+ { proxy["udp-port"] = parseInt(match.trim()); }
shadow_tls_version = comma "shadow-tls-version" equals match:$[0-9]+ { shadowTLS.version = parseInt(match.trim()); }
shadow_tls_sni = comma "shadow-tls-sni" equals match:[^,]+ { shadowTLS.host = match.join(""); }
shadow_tls_password = comma "shadow-tls-password" equals match:[^,]+ { shadowTLS.password = match.join("").replace(/^"(.*?)"$/, '$1').replace(/^'(.*?)'$/, '$1'); }
token = comma "token" equals match:[^,]+ { proxy.token = match.join(""); }
alpn = comma "alpn" equals match:quoted_value {
    const values = parseAlpn(match);
    if (values.length > 0) proxy.alpn = values;
}
h3 = comma "h3" equals flag:bool { if (flag) proxy.network = "h3"; }
quoted_value
    = value:double_quoted_value { return supportsQuotedEscapes() ? unescapeQuotedValue(value) : value; }
    / '"' match:$[^"]* '"' { return match; }
    / "'" match:$[^']* "'" { return supportsQuotedEscapes() ? unescapeQuotedValue(match) : match; }
    / value:uri { return value.trim(); }
double_quoted_value = '"' value:$(("\\" ('"' / "\\") / [^"])*) '"' &(_ ("," / !.)) { return value; }
vless_quoted_value = &{ return proxy.type === "vless"; } value:quoted_value { return value.trim(); }
uuidk = comma "uuid" equals match:[^,]+ { proxy.uuid = match.join(""); }
hysteria2_obfs_password = comma mode:("salamander"/"gecko") "-password" equals value:(
    text:double_quoted_value { return unescapeQuotedValue(text); }
    / quoted_value
) {
    if (proxy.obfs === "gecko" && mode === "salamander") return;
    proxy.obfs = mode;
    proxy["obfs-password"] = value;
}

tag = match:[^=,]* { proxy.name = match.join("").trim(); }
comma = _ "," _
equals = _ "=" _
_ = [ \r\t]*
bool = b:("true"/"false") { return b === "true" }
others = comma [^=,]+ equals [^=,]+
`;
var parser;
function getParser() {
  if (!parser) {
    const generated = peggy.generate(grammars);
    parser = {
      parse: (input) => generated.parse(input, {
        normalizeInlineEchConfigList,
        setSurgeXhttpOption
      })
    };
  }
  return parser;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/peggy/loon.js
var import_buffer = __toESM(require_buffer());
import peggy2 from "peggy";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/transport-path.js
function decodeQueryComponent(value) {
  try {
    return decodeURIComponent(`${value}`.replace(/\+/g, "%20"));
  } catch (e) {
    return value;
  }
}
function splitQueryPart(part) {
  const separatorIndex = part.indexOf("=");
  if (separatorIndex === -1) {
    return {
      key: decodeQueryComponent(part),
      value: ""
    };
  }
  return {
    key: decodeQueryComponent(part.slice(0, separatorIndex)),
    value: decodeQueryComponent(part.slice(separatorIndex + 1))
  };
}
function parseSafeIntegerValue(value) {
  if (!/^\d+$/.test(`${value}`)) return null;
  const parsed = parseInt(`${value}`, 10);
  return Number.isSafeInteger(parsed) ? parsed : null;
}
function extractPathQueryParam(rawPath, paramName) {
  const path = rawPath == null ? "" : `${rawPath}`;
  const queryIndex = path.indexOf("?");
  if (queryIndex === -1) {
    return {
      path,
      value: ""
    };
  }
  const basePath = path.slice(0, queryIndex);
  const query = path.slice(queryIndex + 1);
  const keptParts = [];
  let value = "";
  for (const part of query.split("&")) {
    if (part === "") continue;
    const parsed = splitQueryPart(part);
    if (parsed.key === paramName) {
      if (value === "" && parsed.value !== "") {
        value = parsed.value;
      }
      continue;
    }
    keptParts.push(part);
  }
  return {
    path: keptParts.length > 0 ? `${basePath}?${keptParts.join("&")}` : basePath,
    value
  };
}
function getPathQueryParam(rawPath, paramName) {
  const path = rawPath == null ? "" : `${rawPath}`;
  const queryIndex = path.indexOf("?");
  if (queryIndex === -1) return "";
  const query = path.slice(queryIndex + 1);
  for (const part of query.split("&")) {
    if (part === "") continue;
    const parsed = splitQueryPart(part);
    if (parsed.key === paramName && parsed.value !== "") {
      return parsed.value;
    }
  }
  return "";
}
function getSafeIntegerPathQueryParam(rawPath, paramName) {
  const value = getPathQueryParam(rawPath, paramName);
  const parsed = parseSafeIntegerValue(value);
  if (parsed == null) {
    return {
      value: "",
      parsed: null
    };
  }
  return {
    value,
    parsed
  };
}
function appendPathQueryParam(path, paramName, value) {
  const separator = path.includes("?") ? path.endsWith("?") || path.endsWith("&") ? "" : "&" : "?";
  return `${path}${separator}${encodeURIComponent(
    paramName
  )}=${encodeURIComponent(`${value}`)}`;
}
function setPathQueryParam(rawPath, paramName, value) {
  const path = rawPath == null || rawPath === "" ? "/" : `${rawPath}`;
  const { path: pathWithoutParam } = extractPathQueryParam(path, paramName);
  return appendPathQueryParam(pathWithoutParam, paramName, value);
}
function normalizeWebSocketEarlyDataPath(wsOpts) {
  const networkPath = wsOpts?.path;
  if (!wsOpts) return;
  const { value: ed, parsed: maxEarlyData } = getSafeIntegerPathQueryParam(
    networkPath,
    "ed"
  );
  if (wsOpts["v2ray-http-upgrade"]) {
    if (ed !== "") {
      wsOpts.path = extractPathQueryParam(networkPath, "ed").path;
      wsOpts["v2ray-http-upgrade-fast-open"] = true;
      if (wsOpts["_v2ray-http-upgrade-ed"] == null || `${wsOpts["_v2ray-http-upgrade-ed"]}` === "") {
        wsOpts["_v2ray-http-upgrade-ed"] = ed;
      }
    }
    delete wsOpts["early-data-header-name"];
    delete wsOpts["max-early-data"];
    return;
  }
  if (ed === "") return;
  wsOpts.path = extractPathQueryParam(networkPath, "ed").path;
  if (wsOpts["early-data-header-name"] == null) {
    wsOpts["early-data-header-name"] = "Sec-WebSocket-Protocol";
  }
  if (wsOpts["max-early-data"] == null) {
    wsOpts["max-early-data"] = maxEarlyData;
  }
}
function deleteHttpUpgradeEarlyDataMetadata(wsOpts) {
  if (!wsOpts) return;
  delete wsOpts["_v2ray-http-upgrade-ed"];
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/loon-grpc.js
var LOON_TROJAN_GRPC_H2C = /* @__PURE__ */ Symbol("Loon Trojan gRPC h2c");
function getLoonGrpcSettings(proxy, alpn, muxMaxStreams = proxy._loon_grpc_mux_max_streams) {
  const mode = proxy["grpc-opts"]?.["_grpc-type"];
  if (mode != null && !["gun", "multi"].includes(mode)) {
    throw new Error("Loon grpc-mode must be gun or multi");
  }
  if (alpn && alpn !== "h2") {
    throw new Error("Loon gRPC alpn must be h2");
  }
  const reality = proxy["reality-opts"];
  const tls = proxy.tls ?? (Boolean(reality) || proxy.type === "trojan");
  if (reality && (!isNotBlank(reality["public-key"]) || !isNotBlank(proxy.sni) || ![true, "true"].includes(tls))) {
    throw new Error("Loon gRPC REALITY requires a public-key, sni and TLS");
  }
  let maxStreams;
  if (muxMaxStreams != null) {
    maxStreams = parseSafeIntegerValue(muxMaxStreams);
    if (maxStreams == null || maxStreams < 1 || maxStreams > 16) {
      throw new Error("Loon grpc-mux-max-streams must be 1\u201316");
    }
  }
  return { tls, maxStreams };
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/loon-xhttp.js
import _2 from "lodash";
var PADDING_FIELDS = {
  "padding-bytes": "x-padding-bytes",
  "padding-obfs-mode": "x-padding-obfs-mode",
  "padding-placement": "x-padding-placement",
  "padding-key": "x-padding-key",
  "padding-header": "x-padding-header",
  "padding-method": "x-padding-method"
};
var SESSION_FIELDS = {
  "session-id-placement": "session-placement",
  "session-id-key": "session-key"
};
var XMUX_FIELDS = {
  "xmux-max-concurrency": "reuse-settings.max-concurrency",
  "xmux-max-connections": "reuse-settings.max-connections",
  "xmux-max-reuse-times": "reuse-settings.c-max-reuse-times",
  "xmux-http-max-requests": "reuse-settings.h-max-request-times",
  "xmux-http-max-reusable-secs": "reuse-settings.h-max-reusable-secs",
  "xmux-http-keepalive-secs": "reuse-settings.h-keep-alive-period"
};
var DOWNLOAD_FIELDS = {
  server: "server",
  port: "port",
  host: "host",
  path: "path",
  alpn: "alpn",
  "over-tls": "tls",
  sni: "servername",
  "skip-cert-verify": "skip-cert-verify",
  "tls-profile": "_loon_tls_profile",
  "tls-cert-sha256": "fingerprint",
  "tls-pubkey-sha256": "tls-pubkey-sha256",
  "public-key": "reality-opts.public-key",
  "short-id": "reality-opts.short-id",
  ...XMUX_FIELDS,
  ...PADDING_FIELDS,
  ...SESSION_FIELDS
};
var LOON_XHTTP_FIELDS = {
  mode: "mode",
  "uplink-method": "uplink-http-method",
  "min-post-interval-ms": "sc-min-posts-interval-ms",
  "max-post-bytes": "sc-max-each-post-bytes",
  "uplink-data-placement": "uplink-data-placement",
  "uplink-data-key": "uplink-data-key",
  "uplink-chunk-size": "uplink-chunk-size",
  ...PADDING_FIELDS,
  "no-grpc-header": "no-grpc-header",
  ...SESSION_FIELDS,
  "session-id-table": "session-table",
  "session-id-length": "session-length",
  "seq-placement": "seq-placement",
  "seq-key": "seq-key",
  ...XMUX_FIELDS,
  ...Object.fromEntries(
    Object.entries(DOWNLOAD_FIELDS).map(([key, path]) => [
      `download-${key}`,
      `download-settings.${path}`
    ])
  )
};
function splitAlpn(value) {
  return String(value ?? "").split(",").map((protocol) => protocol.trim()).filter(Boolean);
}
function getLoonXhttpAlpnSettings(endpoint, isDownload = false) {
  const configured = splitAlpn(endpoint.alpn);
  const protocols = configured.filter(
    (protocol) => ["http/1.1", "h2", "h3"].includes(protocol)
  );
  if (configured.length && !protocols.length) {
    const field = isDownload ? "xhttp-download-alpn" : "XHTTP alpn";
    throw new Error(`Loon ${field} must include http/1.1, h2 or h3`);
  }
  const singleProtocol = protocols.length === 1 ? protocols[0] : void 0;
  if (isNotBlank(endpoint["reality-opts"]?.["public-key"])) {
    return { protocols, httpVersion: "h2" };
  }
  if (!isDownload && endpoint.type === "trojan" || [true, "true"].includes(endpoint.tls)) {
    return { protocols, httpVersion: singleProtocol ?? "h2" };
  }
  if (!isDownload && singleProtocol === "h3") {
    throw new Error("Loon XHTTP upload with alpn=h3 requires TLS");
  }
  return { protocols, httpVersion: "http/1.1" };
}
function validateLoonXhttpXmux(opts, uploadVersion, downloadVersion) {
  if (!opts) return;
  for (const [prefix, endpoint, httpVersion] of [
    ["", opts, uploadVersion],
    ["download-", opts["download-settings"], downloadVersion]
  ]) {
    if (!endpoint) continue;
    let hasXmux = false;
    for (const [key, path] of Object.entries(XMUX_FIELDS)) {
      const value = _2.get(endpoint, path);
      if (value == null) continue;
      hasXmux = true;
      const isKeepalive = key === "xmux-http-keepalive-secs";
      const normalized = isKeepalive ? normalizeXhttpIntegerValue(value) : normalizeXhttpNonNegativeRange(value);
      if (normalized == null || isKeepalive && normalized < -1) {
        const expected = isKeepalive ? "an integer of at least -1" : "a non-negative integer or a valid non-negative integer range";
        throw new Error(
          `Loon xhttp-${prefix}${key} must be ${expected}`
        );
      }
    }
    if (httpVersion === "h2") continue;
    const inheritsXmux = prefix === "download-" && httpVersion === "h3" && !hasXmux;
    const reuse = (inheritsXmux ? opts : endpoint)["reuse-settings"];
    if (normalizeXhttpPositiveRange(reuse?.["max-concurrency"]) != null && normalizeXhttpPositiveRange(reuse?.["max-connections"]) != null) {
      const optionPrefix = `xhttp-${prefix}xmux`;
      const source = inheritsXmux ? " (inherited from the upload)" : "";
      throw new Error(
        `Loon ${optionPrefix}-max-concurrency and ${optionPrefix}-max-connections cannot both be positive for ${httpVersion}${source}`
      );
    }
  }
}
function setLoonXhttpOption(opts, key, value) {
  if (key === "header" || key === "download-header") {
    const colon = value.indexOf(":");
    if (colon <= 0) return;
    const name = value.slice(0, colon).trim();
    if (!name || /^host$/i.test(name)) return;
    const target = key === "header" ? opts : opts["download-settings"] ??= {};
    target.headers = {
      ...target.headers,
      [name]: value.slice(colon + 1).trim()
    };
    return;
  }
  if (!Object.prototype.hasOwnProperty.call(LOON_XHTTP_FIELDS, key)) return;
  switch (key.replace(/^download-/, "")) {
    case "padding-obfs-mode":
    case "no-grpc-header":
    case "over-tls":
    case "skip-cert-verify":
      if (value !== "true" && value !== "false") return;
      value = value === "true";
      break;
    case "min-post-interval-ms":
    case "max-post-bytes":
    case "uplink-chunk-size":
      value = normalizeXhttpNonNegativeRange(value) ?? value;
      break;
    case "port":
    case "xmux-http-keepalive-secs":
      value = normalizeXhttpIntegerValue(value) ?? value;
      break;
    case "alpn":
      value = splitAlpn(value);
      if (!value.length) return;
      break;
  }
  _2.set(opts, LOON_XHTTP_FIELDS[key], value);
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/peggy/loon.js
var grammars2 = String.raw`
// global initializer
{{
    function $set(obj, path, value) {
      if (Object(obj) !== obj) return obj;
      if (!Array.isArray(path)) path = path.toString().match(/[^.[\]]+/g) || [];
      path
        .slice(0, -1)
        .reduce((a, c, i) => (Object(a[c]) === a[c] ? a[c] : (a[c] = Math.abs(path[i + 1]) >> 0 === +path[i + 1] ? [] : {})), obj)[
        path[path.length - 1]
      ] = value;
      return obj;
    }
}}

// per-parser initializer
{
    const proxy = {};
    const obfs = {};
    const transport = {};
    const xhttpOpts = {};
    const vlessEncryption = {};
    const shadowTLS = {};
    const $ = {};

    function setXhttpAlpn(endpoint, isDownload = false) {
        const { protocols, httpVersion } = options.getLoonXhttpAlpnSettings(endpoint, isDownload);
        // An explicit default keeps other formats from inheriting the upload ALPN.
        endpoint.alpn = protocols.length ? protocols : [httpVersion];
    }

    function handleTransport() {
        if (transport.type === "tcp") { /* do nothing */ }
        else if (transport.type === "ws") {
            proxy.network = "ws";
            $set(proxy, "ws-opts.path", transport.path);
            $set(proxy, "ws-opts.headers.Host", transport.host);
        } else if (transport.type === "http") {
            proxy.network = "http";
            $set(proxy, "http-opts.path", transport.path);
            $set(proxy, "http-opts.headers.Host", transport.host);
        } else if (transport.type === "grpc") {
            if (proxy.type === "vmess" && proxy.alterId !== 0) {
                throw new Error("VMess gRPC requires AEAD");
            }
            proxy.network = "grpc";
            proxy.udp ??= false;
            const { "service-name": serviceName, mode, host } = transport;
            if (serviceName != null) $set(proxy, "grpc-opts.grpc-service-name", serviceName);
            if (mode != null) $set(proxy, "grpc-opts._grpc-type", mode);
            if (host != null) $set(proxy, "grpc-opts._grpc-authority", host);
            const { tls, maxStreams } = options.getLoonGrpcSettings(
                proxy, proxy.alpn?.join(","), transport["mux-max-streams"]
            );
            proxy.tls = tls;
            if (proxy.type === "trojan" && tls === false) {
                proxy[options.LOON_TROJAN_GRPC_H2C] = true;
            }
            if (maxStreams != null) proxy._loon_grpc_mux_max_streams = maxStreams;
        } else if (transport.type === "xhttp") {
            if (proxy.type === "vmess" && proxy.alterId !== 0) {
                throw new Error("VMess XHTTP requires AEAD");
            }
            proxy.network = "xhttp";
            proxy.udp ??= false;
            setXhttpAlpn(proxy);
            if (transport.path != null) xhttpOpts.path = transport.path;
            if (transport.host != null) xhttpOpts.host = transport.host;
            const download = xhttpOpts["download-settings"];
            if (download) {
                download.tls ??= Boolean(download["reality-opts"]?.["public-key"]);
                setXhttpAlpn(download, true);
                const fingerprint = loonClientFingerprint(download._loon_tls_profile);
                if (fingerprint) download["client-fingerprint"] = fingerprint;
            }
            proxy["xhttp-opts"] = xhttpOpts;
        }
    }

    function handleShadowTLS() {
        if (shadowTLS.password) {
            if (shadowTLS.version < 2) {
                throw new Error("shadow-tls version " + shadowTLS.version + " is not supported");
            }
            proxy.plugin = "shadow-tls";
            proxy["plugin-opts"] = {
                host: shadowTLS.host,
                password: shadowTLS.password,
                version: shadowTLS.version,
            };
            if (proxy.alpn) {
                $set(proxy, "plugin-opts.alpn", proxy.alpn);
                delete proxy.alpn;
            }
        }
    }

    function normalizeVmessSecurity(security) {
        const normalized = String(security || "").trim().toLowerCase();
        const supported = ["none", "auto", "aes-128-gcm", "chacha20-ietf-poly1305"];
        if (!supported.includes(normalized)) return "auto";
        return normalized === "chacha20-ietf-poly1305" ? "chacha20-poly1305" : normalized;
    }

    function loonClientFingerprint(tlsProfile) {
        switch (String(tlsProfile || "").trim()) {
            case "chrome":
            case "chrome147":
                return "chrome";
            case "safari-ios18":
            case "safari-ios-26":
                return "ios";
        }
    }
}

start = (shadowsocksr/shadowsocks/vmess/vless/trojan/https/http/socks5/hysteria2/anytls/tailscale/snell/mieru) {
    return proxy;
}

shadowsocksr = tag equals "shadowsocksr"i address method password (ssr_protocol/ssr_protocol_param/obfs_ssr/obfs_ssr_param/obfs_host/obfs_uri/fast_open/udp_relay/udp_port/tls_profile/alpn/shadow_tls_version/shadow_tls_sni/shadow_tls_password/ip_mode/block_quic/others)*{
    proxy.type = "ssr";
    // handle ssr obfs
    proxy.obfs = obfs.type;
    handleShadowTLS();
}
shadowsocks = tag equals "shadowsocks"i address method password (obfs_typev obfs_hostv)? (obfs_ss/obfs_host/obfs_uri/fast_open/udp_relay/udp_port/tls_profile/alpn/shadow_tls_version/shadow_tls_sni/shadow_tls_password/ip_mode/block_quic/udp_over_tcp/others)* {
    proxy.type = "ss";
    // handle ss obfs
    if (obfs.type == "http" || obfs.type === "tls") {
        proxy.plugin = "obfs";
        $set(proxy, "plugin-opts.mode", obfs.type);
        $set(proxy, "plugin-opts.host", obfs.host);
        $set(proxy, "plugin-opts.path", obfs.path);
    }
    handleShadowTLS();
}
vmess = tag equals "vmess"i address vmess_method uuid (grpc_transport/xhttp_transport/transport/transport_host/transport_path/grpc_option/xhttp_option/over_tls/tls_name/sni/tls_verification/tls_cert_sha256/tls_pubkey_sha256/tls_profile/alpn/vmess_alterId/fast_open/udp_relay/ip_mode/public_key/short_id/block_quic/others)* {
    proxy.type = "vmess";
    proxy.cipher = proxy.cipher || "auto";
    proxy.alterId = proxy.alterId || 0;
    handleTransport();
}
vless = tag equals "vless"i address uuid (grpc_transport/xhttp_transport/transport/transport_host/transport_path/grpc_option/xhttp_option/over_tls/tls_name/sni/tls_verification/tls_cert_sha256/tls_pubkey_sha256/tls_profile/alpn/fast_open/udp_relay/ip_mode/flow/vless_encryption/public_key/short_id/block_quic/others)* {
    proxy.type = "vless";
    const { mode, rtt, padding, "public-keys": publicKeys } = vlessEncryption;
    if (mode && mode !== "none") {
        if (!publicKeys) throw new Error("VLESS encryption requires public keys");
        proxy.encryption = ["mlkem768x25519plus", mode, rtt || "0rtt", padding, publicKeys].filter(Boolean).join(".");
    }
    handleTransport();
}
trojan = tag equals "trojan"i address password (grpc_transport/xhttp_transport/transport/transport_host/transport_path/grpc_option/xhttp_option/over_tls/tls_name/sni/tls_verification/tls_cert_sha256/tls_pubkey_sha256/tls_profile/alpn/fast_open/udp_relay/ip_mode/public_key/short_id/block_quic/others)* {
    proxy.type = "trojan";
    handleTransport();
}
anytls = tag equals "anytls"i address password (transport/transport_host/transport_path/over_tls/tls_name/sni/tls_verification/tls_cert_sha256/tls_pubkey_sha256/tls_profile/alpn/fast_open/udp_relay/ip_mode/public_key/short_id/block_quic/idle_session_check_interval/idle_session_timeout/min_idle_session/max_stream_count/others)* {
    proxy.type = "anytls";
    handleTransport();
}
hysteria2 = tag equals "hysteria2"i address password (tls_name/sni/tls_verification/tls_cert_sha256/tls_pubkey_sha256/tls_profile/alpn/udp_relay/fast_open/download_bandwidth/server_ports/hop_interval/hysteria2_obfs_password/ecn/ip_mode/block_quic/others)* {
    proxy.type = "hysteria2";
}
https = tag equals "https"i address (username password)? (tls_name/sni/tls_verification/tls_cert_sha256/tls_pubkey_sha256/tls_profile/alpn/fast_open/udp_relay/ip_mode/block_quic/others)* {
    proxy.type = "http";
    proxy.tls = true;
}
http = tag equals "http"i address (username password)? (fast_open/udp_relay/ip_mode/block_quic/others)* {
    proxy.type = "http";
}
socks5 = tag equals "socks5"i address (username password)? (over_tls/tls_name/sni/tls_verification/tls_cert_sha256/tls_pubkey_sha256/tls_profile/alpn/fast_open/udp_relay/ip_mode/block_quic/others)* {
    proxy.type = "socks5";
}
tailscale = tag equals "tailscale"i (tailscale_string/tailscale_bool/tailscale_mtu/idle_session_timeout/udp_relay/block_quic/others)* {
    proxy.type = "tailscale";
    if (proxy["exit-node"] === "auto") proxy["exit-node"] = "auto:any";
    if (proxy["exit-node"] === "none") proxy["exit-node"] = "";
}
snell = tag equals ("snell"i/"opensnell"i) address snell_positional_psk? (snell_psk/snell_version/snell_obfs/obfs_host/obfs_uri/udp_relay/ip_mode/block_quic/others)* {
    if (!proxy.psk) throw new Error("Missing Snell PSK");
    proxy.type = "snell";
    proxy.version ??= 4;
    proxy.udp ??= false;
    if (obfs.type === "http") {
        proxy["obfs-opts"] = { mode: obfs.type, host: obfs.host, path: obfs.path };
    }
}
mieru = tag equals "mieru"i address comma user:option_value comma pass:option_value (udp_relay/ip_mode/block_quic/mieru_traffic_pattern/others)* {
    proxy.type = "mieru";
    proxy.transport = "TCP";
    proxy.username = user;
    proxy.password = pass;
    proxy.udp ??= false;
}

tailscale_string = comma key:("auth-key"/"control-url"/"hostname"/"exit-node"/"path-mode"/"ip-mode") equals value:(
    '"' match:$[^"]* '"' { return match; }
    / match:$[^,"]* { return match.trim(); }
) {
    if (value !== "" || key === "exit-node") {
        proxy[key === "ip-mode" ? "ip-version" : key] = value;
    }
}
tailscale_bool = comma key:("accept-routes"/"accept-dns"/"magic-dns") equals flag:bool { proxy[key] = flag; }
tailscale_mtu = comma "mtu" equals match:$[0-9]+ { proxy.mtu = Number(match); }

address = comma server:server comma port:port {
    proxy.server = server;
    proxy.port = port;
}

server = ip/domain

ip = & {
    const start = peg$currPos;
    let j = start;
    while (j < input.length) {
        if (input[j] === ",") break;
        j++;
    }
    peg$currPos = j;
    $.ip = input.substring(start, j).trim();
    return true;
} { return $.ip; }

domain = match:[0-9a-zA-z-_.]+ { 
    const domain = match.join(""); 
    if (/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]/.test(domain)) {
        return domain;
    }
    throw new Error("Invalid domain: " + domain);
}

port = digits:[0-9]+ { 
    const port = parseInt(digits.join(""), 10); 
    if (port >= 0 && port <= 65535) {
    	return port;
    }
    throw new Error("Invalid port number: " + port);
}

method = comma cipher:cipher { 
    proxy.cipher = cipher;
}
vmess_method = comma cipher:$[^,]+ {
    proxy.cipher = normalizeVmessSecurity(cipher);
}
cipher = ("aes-128-cfb"/"aes-128-ctr"/"aes-128-gcm"/"aes-192-cfb"/"aes-192-ctr"/"aes-192-gcm"/"aes-256-cfb"/"aes-256-ctr"/"aes-256-gcm"/"auto"/"bf-cfb"/"camellia-128-cfb"/"camellia-192-cfb"/"camellia-256-cfb"/"chacha20-ietf-poly1305"/"chacha20-ietf"/"chacha20-poly1305"/"chacha20"/"none"/"rc4-md5"/"rc4"/"salsa20"/"xchacha20-ietf-poly1305"/"2022-blake3-aes-128-gcm"/"2022-blake3-aes-256-gcm");

username = & {
    let j = peg$currPos; 
    let start, end;
    let first = true;
    while (j < input.length) {
        if (input[j] === ',') {
            if (first) {
                start = j + 1;
                first = false;
            } else {
                end = j;
                break;
            }
        }
        j++;
    }
    const match = input.substring(start, end);
    if (match.indexOf("=") === -1) {
        $.username = match;
        peg$currPos = end;
        return true;
    }
} { proxy.username = $.username; }
password = comma '"' match:[^"]* '"' { proxy.password = match.join(""); }
uuid = comma '"' match:[^"]+ '"' { proxy.uuid = match.join(""); }

obfs_typev = comma type:("http"/"tls") { obfs.type = type; }
obfs_hostv = comma match:[^,]+ { obfs.host = match.join(""); }

obfs_ss = comma "obfs-name" equals type:("http"/"tls") { obfs.type = type; }

obfs_ssr = comma "obfs" equals type:("plain"/"http_simple"/"http_post"/"random_head"/"tls1.2_ticket_auth"/"tls1.2_ticket_fastauth") { obfs.type = type; }
obfs_ssr_param = comma "obfs-param" equals match:$[^,]+ { proxy["obfs-param"] = match; }

obfs_host = comma "obfs-host" equals value:option_value { obfs.host = value; }
obfs_uri = comma "obfs-uri" equals value:option_value { obfs.path = value; }

snell_positional_psk = comma psk:quoted_value { proxy.psk = psk; }
snell_psk = comma "psk" equals psk:option_value { proxy.psk = psk; }
snell_version = comma "version" equals version:$[0-9]+ { proxy.version = Number(version); }
snell_obfs = comma ("obfs-name"/"obfs") equals type:("none"/"http") { obfs.type = type; }

transport = comma "transport" equals type:("tcp"/"ws"/"http") { transport.type = type; }
transport_host = comma "host" equals value:option_value { transport.host = value; }
transport_path = comma "path" equals value:option_value { transport.path = value; }

grpc_transport = comma "transport" equals "grpc" { transport.type = "grpc"; }
grpc_option = comma "grpc-" key:("service-name"/"mode"/"mux-max-streams") equals value:option_value {
    transport[key] = value;
}

xhttp_transport = comma "transport" equals "xhttp" { transport.type = "xhttp"; }
xhttp_option = comma "xhttp-" key:$[a-z0-9-]+ equals value:option_value {
    options.setLoonXhttpOption(xhttpOpts, key, value);
}

ssr_protocol = comma "protocol" equals protocol:("origin"/"auth_sha1_v4"/"auth_aes128_md5"/"auth_aes128_sha1"/"auth_chain_a"/"auth_chain_b") { proxy.protocol = protocol; }
ssr_protocol_param = comma "protocol-param" equals param:$[^=,]+ { proxy["protocol-param"] = param; }

vmess_alterId = comma "alterId" equals alterId:$[0-9]+ { proxy.alterId = parseInt(alterId); } 

udp_port = comma "udp-port" equals match:$[0-9]+ { proxy["udp-port"] = parseInt(match.trim()); }
shadow_tls_version = comma "shadow-tls-version" equals match:$[0-9]+ { shadowTLS.version = parseInt(match.trim()); }
shadow_tls_sni = comma "shadow-tls-sni" equals match:[^,]+ { shadowTLS.host = match.join(""); }
shadow_tls_password = comma "shadow-tls-password" equals match:[^,]+ { shadowTLS.password = match.join("").replace(/^"(.*?)"$/, '$1').replace(/^'(.*?)'$/, '$1'); }

over_tls = comma "over-tls" equals flag:bool { proxy.tls = flag; }
tls_name = comma sni:("tls-name") equals match:[^,]+ { proxy.sni = match.join("").replace(/^"(.*)"$/, '$1'); }
sni = comma "sni" equals match:[^,]+ { proxy.sni = match.join("").replace(/^"(.*)"$/, '$1'); }
tls_verification = comma "skip-cert-verify" equals flag:bool { proxy["skip-cert-verify"] = flag; }
tls_cert_sha256 = comma "tls-cert-sha256" equals match:[^,]+ { proxy["tls-fingerprint"] = match.join("").replace(/^"(.*)"$/, '$1'); }
tls_pubkey_sha256 = comma "tls-pubkey-sha256" equals match:[^,]+ { proxy["tls-pubkey-sha256"] = match.join("").replace(/^"(.*)"$/, '$1'); }
tls_profile = comma "tls-profile" equals match:[^,]+ {
    const tlsProfile = match.join("").replace(/^"(.*)"$/, '$1').trim();
    proxy["_loon_tls_profile"] = tlsProfile;
    const clientFingerprint = loonClientFingerprint(tlsProfile);
    if (clientFingerprint) proxy["client-fingerprint"] = clientFingerprint;
}
alpn = comma "alpn" equals match:option_value {
    const values = match
        .split(",")
        .map((item) => item.trim())
        .filter((item) => item !== "");
    if (values.length > 0) proxy.alpn = values;
}

flow = comma "flow" equals match:[^,]+ { proxy["flow"] = match.join("").replace(/^"(.*)"$/, '$1'); }
vless_encryption = comma "encryption-" key:("mode"/"rtt"/"public-keys"/"padding") equals value:option_value {
    vlessEncryption[key] = value;
}
public_key = comma "public-key" equals match:[^,]+ { proxy["reality-opts"] = proxy["reality-opts"] || {}; proxy["reality-opts"]["public-key"] = match.join("").replace(/^"(.*)"$/, '$1'); }
short_id = comma "short-id" equals value:option_value { proxy["reality-opts"] = proxy["reality-opts"] || {}; proxy["reality-opts"]["short-id"] = value; }

fast_open = comma "fast-open" equals flag:bool { proxy.tfo = flag; }
udp_relay = comma "udp" equals flag:bool { proxy.udp = flag; }
ip_mode = comma "ip-mode" equals match:[^,]+ { proxy["ip-version"] = match.join(""); }

ecn = comma "ecn" equals flag:bool { proxy.ecn = flag; }
download_bandwidth = comma "download-bandwidth" equals match:[^,]+ { proxy.down = match.join(""); }
server_ports = comma "server-ports" equals '"' match:$[^"]+ '"' { proxy.ports = match.trim().replace(/\s*-\s*/g, "-").replace(/\s*,\s*/g, ","); }
hop_interval = comma "hop-interval" equals match:$[0-9]+ { proxy["hop-interval"] = parseInt(match, 10); }
hysteria2_obfs_password = comma key:("gecko-password-base64"/"gecko-password"/"salamander-password") equals value:option_value {
    if (obfs.passwordKey && obfs.passwordKey !== key) {
        throw new Error("Loon Hysteria 2 obfuscation password options are mutually exclusive");
    }
    obfs.passwordKey = key;
    proxy.obfs = key === "salamander-password" ? "salamander" : "gecko";
    proxy["obfs-password"] = key === "gecko-password-base64" ? options.decodeGeckoPassword(value) : value;
}

mieru_traffic_pattern = comma "traffic-pattern" equals value:option_value {
    if (value) proxy["traffic-pattern"] = value;
}

block_quic = comma "block-quic" equals flag:bool { if(flag) proxy["block-quic"] = "on"; else proxy["block-quic"] = "off"; }

idle_session_check_interval = comma "idle-session-check-interval" equals match:$[0-9]+ { proxy["idle-session-check-interval"] = parseInt(match.trim()); }
idle_session_timeout = comma "idle-session-timeout" equals match:$[0-9]+ { proxy["idle-session-timeout"] = parseInt(match.trim()); }
min_idle_session = comma "min-idle-session" equals match:$[0-9]+ { proxy["min-idle-session"] = parseInt(match.trim()); }
max_stream_count = comma "max-stream-count" equals match:$[0-9]+ { proxy["max-stream-count"] = parseInt(match.trim()); }

udp_over_tcp = comma "udp-over-tcp" equals flag:bool { proxy["udp-over-tcp"] = true; proxy["udp-over-tcp-version"] = 2; }

server_dns = comma "server-dns" equals value:(
    '"' match:$[^"]* '"' { return match; }
    / $(!(comma [a-zA-Z0-9_-]+ equals) [^"])*
) {
    proxy["server-dns"] = value.split(",").map((item) => item.trim()).filter(Boolean);
}

interface_option = comma key:("interface"/"allow-other-interface") equals value:option_value {
    options.setLoonInterfaceOption(proxy, key, value);
}

tag = match:[^=,]* { proxy.name = match.join("").trim(); }
quoted_value = '"' match:$[^"]* '"' { return match; }
option_value = quoted_value / match:$[^,"]* { return match.trim(); }
comma = _ "," _
equals = _ "=" _
_ = [ \r\t]*
bool = b:("true"/"false") { return b === "true" }
others = server_dns / interface_option / (comma [^=,]+ equals [^=,]+)
`;
function setLoonInterfaceOption(proxy, key, value) {
  value = value.trim();
  if (key === "interface") {
    if (value) proxy.interface = value;
  } else if (value === "true" || value === "false") {
    proxy[key] = value === "true";
  }
}
function decodeGeckoPassword(value) {
  const bytes = import_buffer.Buffer.from(value, "base64");
  const password = bytes.toString("utf8");
  if (bytes.toString("base64") !== value || !bytes.equals(import_buffer.Buffer.from(password, "utf8"))) {
    throw new Error("Invalid Loon Hysteria 2 gecko-password-base64");
  }
  return password;
}
var parser2;
function getParser2() {
  if (!parser2) {
    const generated = peggy2.generate(grammars2);
    parser2 = {
      parse: (input) => generated.parse(input, {
        getLoonGrpcSettings,
        LOON_TROJAN_GRPC_H2C,
        getLoonXhttpAlpnSettings,
        setLoonXhttpOption,
        setLoonInterfaceOption,
        decodeGeckoPassword
      })
    };
  }
  return parser2;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/peggy/qx.js
var import_buffer2 = __toESM(require_buffer());
import peggy3 from "peggy";
function decodeQxAlpn(raw) {
  if (typeof raw !== "string") return void 0;
  const hex = raw.trim().replace(/:/g, "");
  if (!hex || hex.length % 2 || /[^0-9a-f]/i.test(hex)) return void 0;
  const bytes = import_buffer2.Buffer.from(hex, "hex");
  const alpn = [];
  for (let offset = 0; offset < bytes.length; ) {
    const length = bytes[offset++];
    if (!length || offset + length > bytes.length) return void 0;
    alpn.push(bytes.subarray(offset, offset + length).toString("utf8"));
    offset += length;
  }
  return alpn;
}
var grammars3 = String.raw`
// global initializer
{{
    function $set(obj, path, value) {
      if (Object(obj) !== obj) return obj;
      if (!Array.isArray(path)) path = path.toString().match(/[^.[\]]+/g) || [];
      path
        .slice(0, -1)
        .reduce((a, c, i) => (Object(a[c]) === a[c] ? a[c] : (a[c] = Math.abs(path[i + 1]) >> 0 === +path[i + 1] ? [] : {})), obj)[
        path[path.length - 1]
      ] = value;
      return obj;
    }
}}

// per-parse initializer
{
	const proxy = {};
    const obfs = {};
    const $ = {};
    let mieruUdpOverTcp = false;

    function setQxHttpObfs(type) {
        // Preserve the original QX http-obfs token for round-trip output,
        // including the upstream "vemss-http" typo that appears in QX
        // examples.
        proxy._qx_obfs_http = type;
        obfs.type = "http";
        return type;
    }

    function handleObfs() {
        if (obfs.type === "ws" || obfs.type === "wss") {
            proxy.network = "ws";
            if (obfs.type === 'wss') {
                proxy.tls = true;
            }
            $set(proxy, "ws-opts.path", obfs.path);
            $set(proxy, "ws-opts.headers.Host", obfs.host);
        } else if (obfs.type === "over-tls") {
            proxy.tls = true;
            // Some QX share links use obfs-host as the TLS server name for
            // plain over-tls TCP nodes instead of the explicit tls-host field.
            // Accept it as a compatibility alias, but do not override tls-host.
            if (obfs.host && !proxy.sni) {
                proxy.sni = obfs.host;
            }
        } else if (obfs.type === "http") {
            proxy.network = "http";
            $set(proxy, "http-opts.path", obfs.path);
            $set(proxy, "http-opts.headers.Host", obfs.host);
        }
    }
}

start = (trojan/shadowsocks/vmess/vless/anytls/mieru/hysteria2/http/socks5) {
    return proxy
}

trojan = "trojan" equals address
    (password/over_tls/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/obfs/obfs_host/obfs_uri/tag/udp_relay/udp_over_tcp/fast_open/server_check_url/reality_base64_pubkey/reality_hex_shortid/others)* {
    proxy.type = "trojan";
    handleObfs();
}

shadowsocks = "shadowsocks" equals address
    (password/method/obfs_ssr/obfs_ss/obfs_host/obfs_uri/ssr_protocol/ssr_protocol_param/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/udp_relay/udp_over_tcp_new/fast_open/tag/server_check_url/reality_base64_pubkey/reality_hex_shortid/others)* {
    if (proxy.protocol || proxy.type === "ssr") {
        proxy.type = "ssr";
        if (!proxy.protocol) {
            proxy.protocol = "origin";
        }
        // handle ssr obfs
        if (obfs.host) proxy["obfs-param"] = obfs.host;
        if (obfs.type) proxy.obfs = obfs.type;
    } else {
        proxy.type = "ss";
        // handle ss obfs
        if (obfs.type == "http" || obfs.type === "tls") {
            proxy.plugin = "obfs";
            $set(proxy, "plugin-opts", {
                mode: obfs.type
            });
        } else if (obfs.type === "ws" || obfs.type === "wss") {
            proxy.plugin = "v2ray-plugin";
            $set(proxy, "plugin-opts.mode", "websocket");
            if (obfs.type === "wss") {
                $set(proxy, "plugin-opts.tls", true);
            }
        } else if (obfs.type === 'over-tls') {
            proxy.tls = true;
            if (obfs.host) {
                proxy.sni = obfs.host;
            }
        }
        if (obfs.type && obfs.type !== 'over-tls') {
            $set(proxy, "plugin-opts.host", obfs.host);
            $set(proxy, "plugin-opts.path", obfs.path);
        }
    }
}

vmess = "vmess" equals address
    (uuid/method/over_tls/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/tag/obfs_vmess/obfs_host/obfs_uri/udp_relay/udp_over_tcp/fast_open/aead/server_check_url/reality_base64_pubkey/reality_hex_shortid/others)* {
    proxy.type = "vmess";
    proxy.cipher = proxy.cipher || "none";
    if (proxy.aead === false) {
        proxy.alterId = 1;
    } else {
        proxy.alterId = 0;
    }
    handleObfs();
}

vless = "vless" equals address
    (uuid/method/over_tls/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/tag/obfs_vless/obfs_host/obfs_uri/udp_relay/udp_over_tcp/fast_open/aead/server_check_url/reality_base64_pubkey/reality_hex_shortid/vless_flow/others)* {
    proxy.type = "vless";
    proxy.cipher = proxy.cipher || "none";
    handleObfs();
}

anytls = "anytls" equals address
    (password/over_tls/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/tag/udp_relay/fast_open/server_check_url/reality_base64_pubkey/reality_hex_shortid/others)* {
    proxy.type = "anytls";
    proxy.tls = true;
}

mieru = "mieru" equals address
    (username/password/over_tls/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/tag/udp_relay/mieru_udp_over_tcp/fast_open/server_check_url/reality_base64_pubkey/reality_hex_shortid/others)* {
    proxy.type = "mieru";
    proxy.udp = proxy.udp === true && mieruUdpOverTcp;
}

hysteria2 = "hysteria2" equals address
    (password/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/udp_relay/download_bandwidth/hysteria2_obfs_password/port_hopping/port_hopping_interval/server_check_url/tag/others)* {
    proxy.type = "hysteria2";
    proxy.tls = true;
}

http = "http" equals address 
    (username/password/over_tls/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/tag/fast_open/udp_relay/udp_over_tcp/server_check_url/reality_base64_pubkey/reality_hex_shortid/others)*{
    proxy.type = "http";
}

socks5 = "socks5" equals address
    (username/password/password/over_tls/tls_host/tls_pubkey_sha256/tls_alpn/tls_no_session_ticket/tls_no_session_reuse/tls_fingerprint/tls_verification/tag/fast_open/udp_relay/udp_over_tcp/server_check_url/reality_base64_pubkey/reality_hex_shortid/others)* {
    proxy.type = "socks5";
}
    
address = server:server ":" port:port {
    proxy.server = server;
    proxy.port = port;
}
server = ip/domain

domain = match:[0-9a-zA-z-_.]+ { 
    const domain = match.join(""); 
    if (/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]/.test(domain)) {
        return domain;
    }
}

ip = & {
    const start = peg$currPos;
    let end;
    let j = start;
    while (j < input.length) {
        if (input[j] === ",") break;
        if (input[j] === ":") end = j;
        j++;
    }
    peg$currPos = end || j;
    $.ip = input.substring(start, end).trim();
    return true;
} { return $.ip; }

port = digits:[0-9]+ { 
    const port = parseInt(digits.join(""), 10); 
    if (port >= 0 && port <= 65535) {
    	return port;
    }
}

username = comma "username" equals username:[^,]+ { proxy.username = username.join("").trim(); }
password = comma "password" equals password:$((!next_parameter .)+) { proxy.password = password.trim(); }
next_parameter = "," _ [^=,]+ equals
uuid = comma "password" equals uuid:[^,]+ { proxy.uuid = uuid.join("").trim(); }

method = comma "method" equals cipher:cipher { 
    proxy.cipher = cipher;
};
cipher = ("aes-128-cfb"/"aes-128-ctr"/"aes-128-gcm"/"aes-192-cfb"/"aes-192-ctr"/"aes-192-gcm"/"aes-256-cfb"/"aes-256-ctr"/"aes-256-gcm"/"bf-cfb"/"cast5-cfb"/"chacha20-ietf-poly1305"/"chacha20-ietf"/"chacha20-poly1305"/"chacha20"/"des-cfb"/"none"/"rc2-cfb"/"rc4-md5-6"/"rc4-md5"/"salsa20"/"xchacha20-ietf-poly1305"/"2022-blake3-aes-128-gcm"/"2022-blake3-aes-256-gcm");
aead = comma "aead" equals flag:bool { proxy.aead = flag; }

udp_relay = comma "udp-relay" equals flag:bool { proxy.udp = flag; }
udp_over_tcp = comma "udp-over-tcp" equals flag:bool { throw new Error("UDP over TCP is not supported"); }
udp_over_tcp_new = comma "udp-over-tcp" equals param:$[^=,]+ { if (param === "sp.v1") { proxy["udp-over-tcp"] = true; proxy["udp-over-tcp-version"] = 1; } else if (param === "sp.v2") { proxy["udp-over-tcp"] = true; proxy["udp-over-tcp-version"] = 2; } else if (param === "true") { proxy["_ssr_python_uot"] = true; } else { throw new Error("Invalid value for udp-over-tcp"); } }
mieru_udp_over_tcp = comma "udp-over-tcp" equals raw:$[^,]* {
    const value = raw.trim();
    if (value !== "true" && value !== "false") {
        throw new Error("mieru udp-over-tcp must be true or false");
    }
    mieruUdpOverTcp = value === "true";
}

download_bandwidth = comma "download-bandwidth" equals value:$[^,]+ { proxy.down = value.trim(); }
hysteria2_obfs_password = comma type:("salamander"/"gecko") "-password" equals value:$((!next_parameter .)*) {
    if (proxy.obfs && proxy.obfs !== type) {
        throw new Error("QX Hysteria 2 cannot combine salamander-password and gecko-password");
    }
    const password = value.trim();
    if (options.byteLength(password, "utf8") < 4) {
        throw new Error("QX Hysteria 2 " + type + "-password must be at least 4 bytes");
    }
    proxy.obfs = type;
    proxy["obfs-password"] = password;
}
port_hopping = comma "port-hopping" equals ports:$(hopping_port (comma hopping_port)*) {
    proxy.ports = ports.replace(/\s/g, "");
}
hopping_port = [0-9]+ (_ "-" _ [0-9]+)?
port_hopping_interval = comma "port-hopping-interval" equals interval:$[0-9]+ {
    const seconds = Number(interval);
    if (seconds >= 5 && seconds <= 3600) {
        proxy["hop-interval"] = seconds;
    }
}

fast_open = comma "fast-open" equals flag:bool { proxy.tfo = flag; }

over_tls = comma "over-tls" equals flag:bool { proxy.tls = flag; }
tls_host = comma sni:("tls-host") equals match:[^,]+ { proxy.sni = match.join("").replace(/^"(.*)"$/, '$1'); }
tls_verification = comma "tls-verification" equals raw:$[^,]+ {
    const value = raw.trim();
    if (value === "true" || value === "false") {
        proxy["skip-cert-verify"] = value !== "true";
    } else {
        proxy["name-cert-verify"] = value;
    }
}
tls_fingerprint = comma "tls-cert-sha256" equals tls_fingerprint:$[^,]+ { proxy["tls-fingerprint"] = tls_fingerprint.trim(); }
tls_pubkey_sha256 = comma "tls-pubkey-sha256" equals param:$[^=,]+ { proxy["tls-pubkey-sha256"] = param; }
tls_alpn = comma "tls-alpn" equals param:$[^=,]+ { proxy["tls-alpn"] = param; }
tls_no_session_ticket = comma "tls-no-session-ticket" equals flag:bool { 
    proxy["tls-no-session-ticket"] = flag;
}
tls_no_session_reuse = comma "tls-no-session-reuse" equals flag:bool { 
    proxy["tls-no-session-reuse"] = flag;
}

obfs_ss = comma "obfs" equals (
    type:("tls"/"wss"/"ws"/"over-tls") { obfs.type = type; return type; }
  / type:("http"/"vmess-http"/"vemss-http"/"shadowsocks-http") {
        // QX accepts multiple http-obfs spellings for ss/vmess/vless; keep
        // the original token so QX output can round-trip it unchanged.
        return setQxHttpObfs(type);
    }
)
obfs_ssr = comma "obfs" equals type:("plain"/"http_simple"/"http_post"/"random_head"/"tls1.2_ticket_auth"/"tls1.2_ticket_fastauth") { proxy.type = "ssr"; obfs.type = type; return type; }
obfs = comma "obfs" equals type:("wss"/"ws"/"over-tls"/"http") { obfs.type = type; return type; };
obfs_vmess = comma "obfs" equals (
    type:("wss"/"ws"/"over-tls") { obfs.type = type; return type; }
  / type:("http"/"vmess-http"/"vemss-http"/"shadowsocks-http") {
        // QX accepts multiple http-obfs spellings for ss/vmess/vless; keep
        // the original token so QX output can round-trip it unchanged.
        return setQxHttpObfs(type);
    }
);
obfs_vless = comma "obfs" equals (
    type:("wss"/"ws"/"over-tls") { obfs.type = type; return type; }
  / type:("http"/"vmess-http"/"vemss-http"/"shadowsocks-http") {
        // QX accepts multiple http-obfs spellings for ss/vmess/vless; keep
        // the original token so QX output can round-trip it unchanged.
        return setQxHttpObfs(type);
    }
);

obfs_host = comma "obfs-host" equals match:[^,]+ { obfs.host = match.join("").replace(/^"(.*)"$/, '$1'); }
obfs_uri = comma "obfs-uri" equals uri:uri { obfs.path = uri; }

ssr_protocol = comma "ssr-protocol" equals protocol:("origin"/"auth_sha1_v4"/"auth_aes128_md5"/"auth_aes128_sha1"/"auth_chain_a"/"auth_chain_b") { proxy.protocol = protocol; return protocol; }
ssr_protocol_param = comma "ssr-protocol-param" equals param:$[^=,]+ { proxy["protocol-param"] = param; }

reality_base64_pubkey = comma "reality-base64-pubkey" equals param:$[^=,]+ {
    $set(proxy, "reality-opts.public-key", param);
 }
reality_hex_shortid = comma "reality-hex-shortid" equals param:$[^=,]+ {
    $set(proxy, "reality-opts.short-id", param);
}

vless_flow = comma "vless-flow" equals param:$[^=,]+ { proxy["flow"] = param; }
server_check_url = comma "server_check_url" equals param:$[^,]+ { proxy["test-url"] = param.trim(); }

uri = $[^,]+

tag = comma "tag" equals tag:[^=,]+ { proxy.name = tag.join(""); }
others = comma [^=,]+ equals [^=,]+
comma = _ "," _
equals = _ "=" _
_ = [ \r\t]*
bool = b:("true"/"false") { return b === "true" }
`;
var parser3;
function getParser3() {
  if (!parser3) {
    const generated = peggy3.generate(grammars3);
    parser3 = {
      parse(input, options) {
        const proxy = generated.parse(input, {
          ...options,
          byteLength: import_buffer2.Buffer.byteLength
        });
        const alpn = decodeQxAlpn(proxy["tls-alpn"]);
        if (alpn) proxy.alpn = alpn;
        return proxy;
      }
    };
  }
  return parser3;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/peggy/trojan-uri.js
var unsafePathSegments = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
var parser4;
function $set(obj, path, value) {
  if (Object(obj) !== obj) return obj;
  if (!Array.isArray(path)) path = path.toString().match(/[^.[\]]+/g) || [];
  if (path.some((segment) => unsafePathSegments.has(segment))) {
    throw new Error("Unsafe property path");
  }
  path.slice(0, -1).reduce((a, c, i) => Object.prototype.hasOwnProperty.call(a, c) && Object(a[c]) === a[c] ? a[c] : a[c] = Math.abs(path[i + 1]) >> 0 === +path[i + 1] ? [] : {}, obj)[path[path.length - 1]] = value;
  return obj;
}
function toBool(str) {
  if (str == null) return void 0;
  return /(TRUE)|1/i.test(str);
}
function isNumericEarlyData(value) {
  return parseSafeIntegerValue(value) != null;
}
function decode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
function parseTrojan(url) {
  const proxy = {};
  const match = url.match(
    /^trojan:\/\/([^@]+)@(\[[^\]]+\]|[^/?#]+):(\d+)(?:\/)?(?:\?([^#]*))?(?:#(.*))?$/
  );
  if (!match) {
    throw new Error("Invalid trojan url");
  }
  const [
    ,
    password,
    server,
    port,
    query,
    name
  ] = match;
  const normalizedServer = server.replace(/^\[|\]$/g, "");
  if ((server.startsWith("[") || server.includes(":")) && !isIPv6(normalizedServer)) {
    throw new Error(`Invalid server: ${server}`);
  }
  proxy.type = "trojan";
  proxy.password = decode(password);
  proxy.server = server;
  proxy.port = Number(port);
  if (!Number.isSafeInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) {
    throw new Error(`Invalid port: ${port}`);
  }
  proxy.name = name ? decode(name) : `${server}:${port}`;
  const params = {};
  if (query) {
    for (const item of query.split("&")) {
      const separatorIndex = item.indexOf("=");
      const key = separatorIndex === -1 ? item : item.slice(0, separatorIndex);
      params[key] = separatorIndex === -1 ? true : decode(item.slice(separatorIndex + 1));
    }
  }
  proxy["skip-cert-verify"] = toBool(params.allowInsecure);
  proxy.sni = params.sni || params.peer;
  proxy["client-fingerprint"] = params.fp ?? params["client-fingerprint"];
  proxy["tls-fingerprint"] = params.pcs;
  proxy._vcn = params.vcn?.split(",").map((name2) => name2.trim()).filter(Boolean);
  proxy["name-cert-verify"] = proxy._vcn?.[0];
  if (params.alpn) {
    proxy.alpn = params.alpn.split(",");
  }
  if (toBool(params.ws)) {
    proxy.network = "ws";
    $set(
      proxy,
      "ws-opts.path",
      params.wspath
    );
  }
  if (params.type) {
    let httpupgrade = false;
    let httpUpgradeEd = "";
    let pathEarlyData = "";
    proxy.network = params.type;
    if (proxy.network === "httpupgrade") {
      proxy.network = "ws";
      httpupgrade = true;
    }
    if (proxy.network === "grpc") {
      proxy["grpc-opts"] = {
        "grpc-service-name": params.serviceName,
        "_grpc-type": params.mode,
        "_grpc-authority": params.authority
      };
    } else {
      if (params.path) {
        let path = params.path;
        if (proxy.network === "ws") {
          const ed = getPathQueryParam(path, "ed");
          if (isNumericEarlyData(ed)) {
            path = extractPathQueryParam(path, "ed").path;
            if (httpupgrade)
              httpUpgradeEd = ed;
            else
              pathEarlyData = ed;
          }
        }
        $set(
          proxy,
          `${proxy.network}-opts.path`,
          path
        );
      }
      if (params.host) {
        $set(
          proxy,
          `${proxy.network}-opts.headers.Host`,
          params.host
        );
      }
      if (httpupgrade) {
        httpUpgradeEd = httpUpgradeEd || (isNumericEarlyData(params.ed) ? String(params.ed) : "");
        $set(
          proxy,
          "ws-opts.v2ray-http-upgrade",
          true
        );
        if (httpUpgradeEd) {
          $set(
            proxy,
            "ws-opts.v2ray-http-upgrade-fast-open",
            true
          );
          $set(
            proxy,
            "ws-opts._v2ray-http-upgrade-ed",
            httpUpgradeEd
          );
        }
      } else if (proxy.network === "ws" && pathEarlyData) {
        $set(
          proxy,
          "ws-opts.max-early-data",
          parseSafeIntegerValue(pathEarlyData)
        );
        $set(
          proxy,
          "ws-opts.early-data-header-name",
          "Sec-WebSocket-Protocol"
        );
      }
    }
    if (params.security === "reality") {
      const opts = {};
      if (params.pbk)
        opts["public-key"] = params.pbk;
      if (params.sid)
        opts["short-id"] = params.sid;
      if (params.spx)
        opts["_spider-x"] = params.spx;
      if (params.mode)
        proxy._mode = params.mode;
      if (params.extra)
        proxy._extra = params.extra;
      if (Object.keys(opts).length) {
        $set(
          proxy,
          "reality-opts",
          opts
        );
      }
    }
  }
  proxy.udp = toBool(params.udp);
  proxy.tfo = toBool(params.tfo);
  return proxy;
}
function getParser4() {
  if (!parser4) {
    parser4 = {
      parse: parseTrojan
    };
  }
  return parser4;
}

// src/core/app/index.js
var app_default = console;

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/index.js
import JSON5 from "json5";

// src/vendors/Sub-Store/backend/src/utils/yaml.js
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
var DEFAULT_PARSE_OPTIONS = {
  logLevel: "error",
  merge: true
};
function retry(fn, content, ...args) {
  try {
    return fn(content, ...args);
  } catch (e) {
    return fn(
      dump(
        fn(
          content.replace(/!<str>\s*/g, "__SubStoreJSYAMLString__"),
          ...args
        )
      ).replace(/__SubStoreJSYAMLString__/g, ""),
      ...args
    );
  }
}
function toSerializable(content) {
  return JSON.parse(JSON.stringify(content));
}
function normalizeParseOptions(options) {
  return {
    ...DEFAULT_PARSE_OPTIONS,
    ...options || {}
  };
}
function normalizeStringifyOptions(options = {}) {
  const {
    forceQuotes,
    lineWidth,
    noArrayIndent,
    noRefs,
    quotingType,
    sortKeys,
    ...rest
  } = options || {};
  const normalized = { ...rest };
  if (typeof lineWidth === "number") {
    normalized.lineWidth = lineWidth <= 0 ? 0 : lineWidth;
  }
  if (typeof noArrayIndent === "boolean") {
    normalized.indentSeq = !noArrayIndent;
  }
  if (typeof noRefs === "boolean") {
    normalized.aliasDuplicateObjects = !noRefs;
  }
  if (typeof sortKeys !== "undefined") {
    normalized.sortMapEntries = sortKeys;
  }
  if (quotingType === "'") {
    normalized.singleQuote = true;
  } else if (quotingType === '"') {
    normalized.singleQuote = false;
  }
  if (forceQuotes) {
    normalized.defaultStringType = quotingType === "'" ? "QUOTE_SINGLE" : "QUOTE_DOUBLE";
  }
  return normalized;
}
function parse(content, options) {
  return parseYaml(content, normalizeParseOptions(options));
}
function stringify(content, options) {
  return stringifyYaml(content, normalizeStringifyOptions(options));
}
function safeLoad(content, ...args) {
  return retry(parse, toSerializable(content), ...args);
}
function load(content, ...args) {
  return retry(parse, toSerializable(content), ...args);
}
function safeDump(content, ...args) {
  return stringify(toSerializable(content), ...args);
}
function dump(content, ...args) {
  return stringify(toSerializable(content), ...args);
}
var yaml_default = {
  safeLoad,
  load,
  safeDump,
  dump,
  parse: safeLoad,
  stringify: safeDump
};

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/index.js
import _3 from "lodash";
import { Base64 } from "js-base64";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/vmess-security.js
var VMESS_SECURITY_AUTO = "auto";
var VMESS_SECURITY_COMMON_VALUES = [
  VMESS_SECURITY_AUTO,
  "none",
  "zero",
  "aes-128-gcm",
  "chacha20-poly1305"
];
var VMESS_SECURITY_CLASH_VALUES = [
  VMESS_SECURITY_AUTO,
  "aes-128-gcm",
  "chacha20-poly1305",
  "none"
];
var VMESS_SECURITY_QX_METHOD_VALUES = ["none", "chacha20-poly1305"];
var VMESS_SECURITY_ALIASES = {
  "chacha20-ietf-poly1305": "chacha20-poly1305"
};
function normalizeSecurityValue(security) {
  if (security == null) return "";
  return `${security}`.trim().toLowerCase();
}
function canonicalizeVmessSecurity(security) {
  return VMESS_SECURITY_ALIASES[security] || security;
}
function normalizeVmessSecurity(security, supportedValues = VMESS_SECURITY_COMMON_VALUES, { acceptAliases = true, fallback = VMESS_SECURITY_AUTO } = {}) {
  const normalized = normalizeSecurityValue(security);
  if (!normalized) return fallback;
  const normalizedSupported = supportedValues.map(normalizeSecurityValue);
  if (normalizedSupported.includes(normalized)) {
    return canonicalizeVmessSecurity(normalized);
  }
  const canonical = canonicalizeVmessSecurity(normalized);
  const canonicalSupported = normalizedSupported.map(
    canonicalizeVmessSecurity
  );
  if (acceptAliases && canonicalSupported.includes(canonical)) {
    return canonical;
  }
  return fallback;
}
function normalizeClashVmessSecurity(security) {
  return normalizeVmessSecurity(security, VMESS_SECURITY_CLASH_VALUES);
}
function formatQXVmessMethod(security) {
  return normalizeVmessSecurity(security, VMESS_SECURITY_QX_METHOD_VALUES, {
    fallback: "chacha20-poly1305"
  });
}
function formatLoonVmessSecurity(security) {
  const normalized = normalizeClashVmessSecurity(security);
  return normalized === "chacha20-poly1305" ? "chacha20-ietf-poly1305" : normalized;
}
function formatSurgeVmessEncryptMethod(security) {
  const normalized = normalizeVmessSecurity(security, [
    "aes-128-gcm",
    "chacha20-poly1305"
  ]);
  if (normalized === VMESS_SECURITY_AUTO) return void 0;
  return normalized === "chacha20-poly1305" ? "chacha20-ietf-poly1305" : normalized;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/snell.js
var import_buffer3 = __toESM(require_buffer());
var SNELL_V6_MODES = ["default", "unshaped", "unsafe-raw"];
function normalizeSnellV6Mode(mode) {
  if (mode == null || `${mode}`.trim() === "") return void 0;
  const normalized = `${mode}`.trim().toLowerCase();
  if (!SNELL_V6_MODES.includes(normalized)) {
    throw new Error(`Snell mode ${mode} is not supported`);
  }
  return normalized;
}
function isValidSnellV6Psk(psk) {
  if (typeof psk !== "string" && !Number.isFinite(psk)) return false;
  const length = import_buffer3.Buffer.byteLength(String(psk), "utf8");
  return length >= 12 && length <= 255;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/parsers/index.js
function splitURIFragment(raw) {
  const [__, content, fragment] = /^(.*?)(?:#(.*?))?$/.exec(raw);
  return {
    content,
    fragment: fragment != null ? decodeURIComponent(fragment) : void 0
  };
}
function decodeShadowsocksUserInfo(rawUserInfoStr) {
  const separatorIndex = rawUserInfoStr.indexOf(":");
  if (separatorIndex !== -1) {
    return [
      decodeURIComponent(rawUserInfoStr.slice(0, separatorIndex)),
      decodeURIComponent(rawUserInfoStr.slice(separatorIndex + 1))
    ].join(":");
  }
  const decodedUserInfoStr = decodeURIComponent(rawUserInfoStr);
  if (decodedUserInfoStr.includes(":")) {
    return decodedUserInfoStr;
  }
  return Base64.decode(decodedUserInfoStr);
}
function isNumericEarlyData2(value) {
  if (value == null || !/^\d+$/.test(`${value}`)) return false;
  return Number.isSafeInteger(parseInt(`${value}`, 10));
}
function extractEarlyDataFromPath(path) {
  const ed = getPathQueryParam(path, "ed");
  if (!isNumericEarlyData2(ed)) {
    return {
      path,
      ed: ""
    };
  }
  return {
    path: extractPathQueryParam(path, "ed").path,
    ed
  };
}
function parseEarlyDataSize(value) {
  const raw = `${value}`;
  if (!/^\d+$/.test(raw)) {
    throw new Error(`bad WebSocket max early data size: ${value}`);
  }
  const parsed = parseInt(raw, 10);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`bad WebSocket max early data size: ${value}`);
  }
  return parsed;
}
function splitURIHostList(host) {
  if (Array.isArray(host)) {
    return host.flatMap((item) => splitURIHostList(item) || []);
  }
  if (typeof host !== "string") {
    return host == null ? void 0 : [host];
  }
  const hosts = host.split(",").map((item) => item.trim()).filter(Boolean);
  return hosts.length > 0 ? hosts : void 0;
}
function parseWireGuardURIAddressValue(value) {
  if (value == null) return null;
  const raw = `${value}`.trim();
  if (!raw) return null;
  const [, hostRaw = raw, cidrRaw] = /^(.*?)(?:\/(\d+))?$/.exec(raw) || [];
  const host = `${hostRaw}`.trim().replace(/^\[/, "").replace(/\]$/, "");
  const normalizeCIDR = (cidr, max) => {
    if (cidr == null) return void 0;
    if (!/^\d+$/.test(cidr)) return void 0;
    const parsed = parseInt(cidr, 10);
    if (parsed < 0 || parsed > max) return void 0;
    return parsed;
  };
  if (isIPv4(host)) {
    return {
      family: "ipv4",
      address: host,
      cidr: normalizeCIDR(cidrRaw, 32)
    };
  }
  if (isIPv6(host)) {
    return {
      family: "ipv6",
      address: host,
      cidr: normalizeCIDR(cidrRaw, 128)
    };
  }
  return null;
}
function URI_PROXY() {
  const name = "URI PROXY Parser";
  const test = (line) => {
    return /^(socks5\+tls|socks5|http|https):\/\//.test(line);
  };
  const parse2 = (line) => {
    let [__, type, tls, username, password, server, port, query, name2] = line.match(
      /^(socks5|http|http)(\+tls|s)?:\/\/(?:(.*?):(.*?)@)?(.*?)(?::(\d+?))?\/?(\?.*?)?(?:#(.*?))?$/
    );
    if (port) {
      port = parseInt(port, 10);
    } else {
      if (tls) {
        port = 443;
      } else if (type === "http") {
        port = 80;
      } else {
        app_default.error(`port is not present in line: ${line}`);
        throw new Error(`port is not present in line: ${line}`);
      }
      app_default.info(`port is not present in line: ${line}, set to ${port}`);
    }
    const proxy = {
      name: name2 != null ? decodeURIComponent(name2) : `${type} ${server}:${port}`,
      type,
      tls: tls ? true : false,
      server,
      port,
      username: username != null ? decodeURIComponent(username) : void 0,
      password: password != null ? decodeURIComponent(password) : void 0
    };
    if (tls && query) {
      const fingerprint = getPathQueryParam(query, "fp") || getPathQueryParam(query, "client-fingerprint");
      if (fingerprint) proxy["client-fingerprint"] = fingerprint;
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_Naive() {
  const name = "URI NaiveProxy Parser";
  const test = (line) => /^naive\+(https|quic):\/\//i.test(line);
  const parse2 = (line) => {
    const { content, fragment } = splitURIFragment(line);
    const match = /^naive\+(https|quic):\/\/(?:([^:@/?]*):([^@/?]*)@)?(\[[^\]]+\]|[^:/?@\s]+)(?::(\d+))?\/?(\?.*)?$/i.exec(
      content
    );
    if (!match) throw new Error("Invalid NaiveProxy URI");
    const [, protocol, username, password, server, port = "443", query] = match;
    if (Number(port) < 1 || Number(port) > 65535)
      throw new Error("Invalid NaiveProxy port");
    const proxy = {
      type: "naive",
      name: fragment || `naive ${server}:${port}`,
      server,
      port: Number(port),
      protocol: protocol.toLowerCase()
    };
    if (username != null) {
      proxy.username = decodeURIComponent(username);
      proxy.password = decodeURIComponent(password);
    }
    const headers = getPathQueryParam(query, "extra-headers");
    if (headers) proxy["extra-headers"] = headers;
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_SOCKS() {
  const name = "URI SOCKS Parser";
  const test = (line) => {
    return /^socks:\/\//.test(line);
  };
  const parse2 = (line) => {
    let [__, type, auth, server, port, query, name2] = line.match(
      /^(socks)?:\/\/(?:(.*)@)?(.*?)(?::(\d+?))?(\?.*?)?(?:#(.*?))?$/
    );
    if (port) {
      port = parseInt(port, 10);
    } else {
      app_default.error(`port is not present in line: ${line}`);
      throw new Error(`port is not present in line: ${line}`);
    }
    let username, password;
    if (auth) {
      const parsed = Base64.decode(decodeURIComponent(auth)).split(":");
      username = parsed[0];
      password = parsed[1];
    }
    const proxy = {
      name: name2 != null ? decodeURIComponent(name2) : `${type} ${server}:${port}`,
      type: "socks5",
      server,
      port,
      username,
      password
    };
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_SS() {
  const name = "URI SS Parser";
  const test = (line) => {
    return /^ss:\/\//.test(line);
  };
  const parse2 = (line) => {
    let { content, fragment: name2 } = splitURIFragment(
      line.split("ss://")[1]
    );
    const proxy = {
      type: "ss"
    };
    let serverAndPortArray = content.match(/@([^/?]*)(\/|\?|$)/);
    let userInfoStr = decodeShadowsocksUserInfo(content.split("@")[0]);
    let query = "";
    if (!serverAndPortArray) {
      if (content.includes("?")) {
        const parsed = content.match(/^(.*)(\?.*)$/);
        content = parsed[1];
        query = parsed[2];
      }
      content = Base64.decode(content);
      if (query) {
        if (/(&|\?)v2ray-plugin=/.test(query)) {
          const parsed = query.match(/(&|\?)v2ray-plugin=(.*?)(&|$)/);
          let v2rayPlugin = parsed[2];
          if (v2rayPlugin) {
            proxy.plugin = "v2ray-plugin";
            proxy["plugin-opts"] = JSON.parse(
              Base64.decode(v2rayPlugin)
            );
          }
        }
        content = `${content}${query}`;
      }
      userInfoStr = content.match(/(^.*)@/)?.[1];
      serverAndPortArray = content.match(/@([^/@]*)(\/|$)/);
    } else if (content.includes("?")) {
      const parsed = content.match(/(\?.*)$/);
      query = parsed[1];
    }
    const params = {};
    for (const addon of query.replace(/^\?/, "").split("&")) {
      if (addon) {
        const [key, valueRaw] = addon.split("=");
        let value = valueRaw;
        value = decodeURIComponent(valueRaw);
        params[key] = value;
      }
    }
    proxy.tls = params.security && params.security !== "none";
    proxy["skip-cert-verify"] = !!params["allowInsecure"];
    proxy.sni = params["sni"] || params["peer"];
    proxy["client-fingerprint"] = params.fp;
    proxy.alpn = params.alpn ? decodeURIComponent(params.alpn).split(",") : void 0;
    if (params["ws"]) {
      proxy.network = "ws";
      _3.set(proxy, "ws-opts.path", params["wspath"]);
    }
    if (params["type"]) {
      let httpupgrade;
      let httpUpgradeEd = "";
      let pathEarlyData = "";
      proxy.network = params["type"];
      if (proxy.network === "httpupgrade") {
        proxy.network = "ws";
        httpupgrade = true;
      }
      if (["grpc"].includes(proxy.network)) {
        proxy[proxy.network + "-opts"] = {
          "grpc-service-name": params["serviceName"],
          "_grpc-type": params["mode"],
          "_grpc-authority": params["authority"]
        };
      } else {
        if (params["path"]) {
          let transportPath = params["path"];
          if (proxy.network === "ws") {
            const extracted = extractEarlyDataFromPath(transportPath);
            transportPath = extracted.path;
            if (httpupgrade) {
              httpUpgradeEd = extracted.ed;
            } else {
              pathEarlyData = extracted.ed;
            }
          }
          _3.set(proxy, proxy.network + "-opts.path", transportPath);
        }
        if (params["host"]) {
          _3.set(
            proxy,
            proxy.network + "-opts.headers.Host",
            decodeURIComponent(params["host"])
          );
        }
        if (httpupgrade) {
          httpUpgradeEd = httpUpgradeEd || (isNumericEarlyData2(params.ed) ? `${params.ed}` : "");
          _3.set(
            proxy,
            proxy.network + "-opts.v2ray-http-upgrade",
            true
          );
          if (httpUpgradeEd !== "") {
            _3.set(
              proxy,
              proxy.network + "-opts.v2ray-http-upgrade-fast-open",
              true
            );
            _3.set(
              proxy,
              proxy.network + "-opts._v2ray-http-upgrade-ed",
              httpUpgradeEd
            );
          }
        } else if (proxy.network === "ws" && pathEarlyData !== "") {
          _3.set(
            proxy,
            proxy.network + "-opts.max-early-data",
            parseEarlyDataSize(pathEarlyData)
          );
          _3.set(
            proxy,
            proxy.network + "-opts.early-data-header-name",
            "Sec-WebSocket-Protocol"
          );
        }
      }
      if (["reality"].includes(params.security)) {
        const opts = {};
        if (params.pbk) {
          opts["public-key"] = params.pbk;
        }
        if (params.sid) {
          opts["short-id"] = params.sid;
        }
        if (params.spx) {
          opts["_spider-x"] = params.spx;
        }
        if (params.mode) {
          proxy._mode = params.mode;
        }
        if (Object.keys(opts).length > 0) {
          _3.set(proxy, params.security + "-opts", opts);
        }
      }
      if (params.extra && (proxy.network === "xhttp" || params.security === "reality")) {
        proxy._extra = params.extra;
      }
    }
    proxy.udp = ![false, 0, "0", "false", "off"].includes(
      typeof params["udp"] === "string" ? params["udp"].toLowerCase() : params["udp"]
    );
    const serverAndPort = serverAndPortArray[1];
    const portIdx = serverAndPort.lastIndexOf(":");
    proxy.server = serverAndPort.substring(0, portIdx);
    proxy.port = `${serverAndPort.substring(portIdx + 1)}`.match(
      /\d+/
    )?.[0];
    let userInfo = userInfoStr.match(/(^.*?):(.*$)/);
    proxy.cipher = userInfo?.[1];
    proxy.password = userInfo?.[2];
    const pluginMatch = content.match(/[?&]plugin=([^&]+)/);
    const shadowTlsMatch = content.match(/[?&]shadow-tls=([^&]+)/);
    const gostMatch = content.match(/[?&]gost=([^&]+)/);
    if (pluginMatch) {
      const pluginInfo = ("plugin=" + decodeURIComponent(pluginMatch[1])).split(";");
      const params2 = {};
      for (const item of pluginInfo) {
        const separatorIndex = item.indexOf("=");
        if (separatorIndex === -1) {
          if (item) params2[item] = true;
          continue;
        }
        const key = item.slice(0, separatorIndex);
        const val = item.slice(separatorIndex + 1).replace(/\\=/g, "=");
        if (key) params2[key] = val || true;
      }
      switch (params2.plugin) {
        case "obfs-local":
        case "simple-obfs":
          proxy.plugin = "obfs";
          proxy["plugin-opts"] = {
            mode: params2.obfs,
            host: getIfNotBlank(params2["obfs-host"])
          };
          break;
        case "v2ray-plugin":
          proxy.plugin = "v2ray-plugin";
          proxy["plugin-opts"] = {
            mode: getIfNotBlank(params2["obfs"]) || getIfNotBlank(params2["mode"]) || "websocket",
            host: getIfNotBlank(params2["obfs-host"]) || getIfNotBlank(params2["host"]),
            path: getIfNotBlank(params2.path),
            tls: getIfPresent(params2.tls),
            sni: getIfPresent(params2.sni),
            "skip-cert-verify": ["1", "true", 1, true].includes(
              params2["skip-cert-verify"]
            ),
            mux: /^\d+$/.test(params2.mux) ? parseInt(params2.mux, 10) : void 0
          };
          break;
        case "shadow-tls": {
          proxy.plugin = "shadow-tls";
          const version = getIfNotBlank(params2["version"]);
          proxy["plugin-opts"] = {
            host: getIfNotBlank(params2["host"]),
            password: getIfNotBlank(params2["password"]),
            version: version ? parseInt(version, 10) : void 0
          };
          break;
        }
        default:
          throw new Error(
            `Unsupported plugin option: ${params2.plugin}`
          );
      }
    }
    if (shadowTlsMatch) {
      const params2 = JSON.parse(Base64.decode(shadowTlsMatch[1]));
      const version = getIfNotBlank(params2["version"]);
      const address = getIfNotBlank(params2["address"]);
      const port = getIfNotBlank(params2["port"]);
      proxy.plugin = "shadow-tls";
      proxy["plugin-opts"] = {
        host: getIfNotBlank(params2["host"]),
        password: getIfNotBlank(params2["password"]),
        version: version ? parseInt(version, 10) : void 0
      };
      if (address) {
        proxy.server = address;
      }
      if (port) {
        proxy.port = parseInt(port, 10);
      }
    }
    if (gostMatch) {
      const params2 = JSON.parse(
        Base64.decode(decodeURIComponent(gostMatch[1]))
      );
      const address = getIfNotBlank(params2["address"]);
      const port = getIfNotBlank(params2["port"]);
      const route = getIfNotBlank(params2["route"]);
      const normalizedRoute = route?.trim().toLowerCase();
      const isWebsocketRoute = ["ws", "wss", "websocket"].includes(
        normalizedRoute
      );
      proxy.plugin = "gost-plugin";
      proxy["plugin-opts"] = {
        mode: isWebsocketRoute ? "websocket" : route,
        host: getIfNotBlank(params2["host"]),
        path: getIfNotBlank(params2["path"])
      };
      if (normalizedRoute === "wss") {
        proxy["plugin-opts"].tls = true;
      }
      if (address) {
        proxy.server = address;
      }
      if (port) {
        proxy.port = parseInt(port, 10);
      }
    }
    if (/(&|\?)uot=(1|true)/i.test(query)) {
      proxy["udp-over-tcp"] = true;
    }
    if (/(&|\?)tfo=(1|true)/i.test(query)) {
      proxy.tfo = true;
    }
    proxy.name = name2 ?? `SS ${proxy.server}:${proxy.port}`;
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_SSR() {
  const name = "URI SSR Parser";
  const test = (line) => {
    return /^ssr:\/\//.test(line);
  };
  const parse2 = (line) => {
    line = Base64.decode(line.split("ssr://")[1]);
    let splitIdx = line.indexOf(":origin");
    if (splitIdx === -1) {
      splitIdx = line.indexOf(":auth_");
    }
    const serverAndPort = line.substring(0, splitIdx);
    const server = serverAndPort.substring(
      0,
      serverAndPort.lastIndexOf(":")
    );
    const port = serverAndPort.substring(
      serverAndPort.lastIndexOf(":") + 1
    );
    let params = line.substring(splitIdx + 1).split("/?")[0].split(":");
    let proxy = {
      type: "ssr",
      server,
      port,
      protocol: params[0],
      cipher: params[1],
      obfs: params[2],
      password: Base64.decode(params[3])
    };
    const other_params = {};
    line = line.split("/?")[1].split("&");
    if (line.length > 1) {
      for (const item of line) {
        let [key, val] = item.split("=");
        val = val.trim();
        if (val.length > 0 && val !== "(null)") {
          other_params[key] = val;
        }
      }
    }
    proxy = {
      ...proxy,
      name: other_params.remarks ? Base64.decode(other_params.remarks) : proxy.server,
      "protocol-param": getIfNotBlank(
        Base64.decode(
          other_params.protoparam || other_params.protocolparam || ""
        ).replace(/\s/g, "")
      ),
      "obfs-param": getIfNotBlank(
        Base64.decode(other_params.obfsparam || "").replace(/\s/g, "")
      )
    };
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_VMess() {
  const name = "URI VMess Parser";
  const test = (line) => {
    return /^vmess:\/\//.test(line);
  };
  const parse2 = (line) => {
    if (/^vmess:\/\/[^/?#]+@/.test(line)) {
      return URI_VLESS().parse(line, "vmess");
    }
    let { content: lineWithoutFragment, fragment: fragmentName } = splitURIFragment(line.split("vmess://")[1]);
    let content = Base64.decode(lineWithoutFragment.replace(/\?.*?$/, ""));
    if (/=\s*vmess/.test(content)) {
      const partitions = content.split(",").map((p) => p.trim());
      const params = {};
      for (const part of partitions) {
        if (part.indexOf("=") !== -1) {
          const [key, val] = part.split("=");
          params[key.trim()] = val.trim();
        }
      }
      const proxy = {
        name: partitions[0].split("=")[0].trim(),
        type: "vmess",
        server: partitions[1],
        port: partitions[2],
        cipher: normalizeVmessSecurity(
          getIfNotBlank(partitions[3], "auto")
        ),
        uuid: partitions[4].match(/^"(.*)"$/)[1],
        tls: params.obfs === "wss",
        udp: getIfPresent(params["udp-relay"]),
        tfo: getIfPresent(params["fast-open"]),
        "skip-cert-verify": isPresent(params["tls-verification"]) ? !params["tls-verification"] : void 0
      };
      if (isPresent(params.obfs)) {
        if (params.obfs === "ws" || params.obfs === "wss") {
          proxy.network = "ws";
          proxy["ws-opts"].path = (getIfNotBlank(params["obfs-path"]) || '"/"').match(/^"(.*)"$/)[1];
          let obfs_host = params["obfs-header"];
          if (obfs_host && obfs_host.indexOf("Host") !== -1) {
            obfs_host = obfs_host.match(
              /Host:\s*([a-zA-Z0-9-.]*)/
            )[1];
          }
          if (isNotBlank(obfs_host)) {
            proxy["ws-opts"].headers = {
              Host: obfs_host
            };
          }
        } else {
          throw new Error(`Unsupported obfs: ${params.obfs}`);
        }
      }
      if (isNotBlank(fragmentName)) {
        proxy.name = fragmentName;
      }
      return proxy;
    } else {
      let params = {};
      try {
        params = JSON.parse(content);
      } catch (e) {
        let [__, base64Line, qs] = /(^[^?]+?)\/?\?(.*)$/.exec(
          lineWithoutFragment
        );
        content = Base64.decode(base64Line);
        for (const addon of qs.split("&")) {
          const [key, valueRaw] = addon.split("=");
          let value = valueRaw;
          value = decodeURIComponent(valueRaw);
          if (value.indexOf(",") === -1) {
            params[key] = value;
          } else {
            params[key] = value.split(",");
          }
        }
        let [___, cipher, uuid, server2, port2] = /(^[^:]+?):([^:]+?)@(.*):(\d+)$/.exec(content);
        params.scy = cipher;
        params.id = uuid;
        params.port = port2;
        params.add = server2;
      }
      const server = params.add;
      const port = parseInt(getIfPresent(params.port), 10);
      const proxy = {
        name: params.ps ?? params.remarks ?? params.remark ?? `VMess ${server}:${port}`,
        type: "vmess",
        server,
        port,
        // https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link
        // https://github.com/XTLS/Xray-core/issues/91
        cipher: normalizeVmessSecurity(params.scy),
        uuid: params.id,
        alterId: parseInt(
          getIfPresent(params.aid ?? params.alterId, 0),
          10
        ),
        tls: ["tls", true, 1, "1"].includes(params.tls),
        "skip-cert-verify": isPresent(params.verify_cert) ? !params.verify_cert : void 0
      };
      if (!proxy["skip-cert-verify"] && isPresent(params.allowInsecure)) {
        proxy["skip-cert-verify"] = /(TRUE)|1/i.test(
          params.allowInsecure
        );
      }
      if (proxy.tls) {
        if (params.sni && params.sni !== "") {
          proxy.sni = params.sni;
        } else if (params.peer && params.peer !== "") {
          proxy.sni = params.peer;
        }
      }
      let httpupgrade = false;
      if (params.net === "ws" || params.obfs === "websocket") {
        proxy.network = "ws";
      } else if (["http"].includes(params.obfs) || ["http"].includes(params.type)) {
        proxy.network = "http";
      } else if (params.net === "http") {
        proxy.network = "h2";
      } else if (["grpc", "kcp", "quic"].includes(params.net)) {
        proxy.network = params.net;
      } else if (params.net === "httpupgrade" || proxy.network === "httpupgrade") {
        proxy.network = "ws";
        httpupgrade = true;
      } else if (params.net === "h2" || proxy.network === "h2") {
        proxy.network = "h2";
      }
      if (proxy.network) {
        let transportHost = params.host ?? params.obfsParam;
        try {
          const parsedObfs = JSON.parse(transportHost);
          const parsedHost = parsedObfs?.Host;
          if (parsedHost) {
            transportHost = parsedHost;
          }
        } catch (e) {
        }
        let transportPath = params.path;
        let httpUpgradeEd = "";
        let pathEarlyData = "";
        if (proxy.network === "ws" && transportPath) {
          const extracted = extractEarlyDataFromPath(transportPath);
          transportPath = extracted.path;
          if (httpupgrade) {
            httpUpgradeEd = extracted.ed;
          } else {
            pathEarlyData = extracted.ed;
          }
        }
        if (["ws"].includes(proxy.network)) {
          transportPath = transportPath || "/";
        }
        if (proxy.network === "http") {
          if (transportHost) {
            transportHost = transportHost.split(",").map((i) => i.trim());
            transportHost = Array.isArray(transportHost) ? transportHost[0] : transportHost;
          }
          if (transportPath) {
            transportPath = Array.isArray(transportPath) ? transportPath[0] : transportPath;
          } else {
            transportPath = "/";
          }
        } else if (proxy.network === "h2") {
          if (!transportPath) {
            transportPath = "/";
          }
        }
        if (transportPath || transportHost || ["kcp", "quic"].includes(proxy.network)) {
          if (["grpc"].includes(proxy.network)) {
            proxy[`${proxy.network}-opts`] = {
              "grpc-service-name": getIfNotBlank(transportPath),
              "_grpc-type": getIfNotBlank(params.type),
              "_grpc-authority": getIfNotBlank(params.authority)
            };
          } else if (["kcp", "quic"].includes(proxy.network)) {
            proxy[`${proxy.network}-opts`] = {
              [`_${proxy.network}-type`]: getIfNotBlank(
                params.type
              ),
              [`_${proxy.network}-host`]: getIfNotBlank(
                getIfNotBlank(transportHost)
              ),
              [`_${proxy.network}-path`]: getIfNotBlank(transportPath)
            };
          } else {
            const opts = {
              path: getIfNotBlank(transportPath)
            };
            const normalizedTransportHost = getIfNotBlank(transportHost);
            if (proxy.network === "h2") {
              const h2Hosts = splitURIHostList(
                normalizedTransportHost
              );
              if (h2Hosts) {
                opts.host = h2Hosts;
              }
            } else {
              opts.headers = { Host: normalizedTransportHost };
            }
            if (httpupgrade) {
              opts["v2ray-http-upgrade"] = true;
              httpUpgradeEd = httpUpgradeEd || (isNumericEarlyData2(params.ed) ? `${params.ed}` : "");
              if (httpUpgradeEd !== "") {
                opts["v2ray-http-upgrade-fast-open"] = true;
                opts["_v2ray-http-upgrade-ed"] = httpUpgradeEd;
              }
            } else if (proxy.network === "ws" && pathEarlyData !== "") {
              opts["max-early-data"] = parseEarlyDataSize(pathEarlyData);
              opts["early-data-header-name"] = "Sec-WebSocket-Protocol";
            }
            proxy[`${proxy.network}-opts`] = opts;
          }
        } else {
          delete proxy.network;
        }
      }
      proxy["client-fingerprint"] = params.fp ?? params["client-fingerprint"];
      proxy.alpn = params.alpn ? params.alpn.split(",") : void 0;
      if (isNotBlank(fragmentName)) {
        proxy.name = fragmentName;
      }
      return proxy;
    }
  };
  return { name, test, parse: parse2 };
}
function URI_VLESS() {
  const name = "URI VLESS Parser";
  const test = (line) => {
    return /^vless:\/\//.test(line);
  };
  const parse2 = (line, protocol = "vless") => {
    const mapXmuxToReuseSettings = (xmux) => {
      if (!isPlainObject(xmux)) {
        return void 0;
      }
      const reuseSettings = {};
      const xmuxFieldMap = {
        maxConnections: "max-connections",
        maxConcurrency: "max-concurrency",
        cMaxReuseTimes: "c-max-reuse-times",
        hMaxRequestTimes: "h-max-request-times",
        hMaxReusableSecs: "h-max-reusable-secs"
      };
      for (const [sourceKey, targetKey] of Object.entries(xmuxFieldMap)) {
        const normalizedValue = normalizeXhttpNonNegativeRange(
          xmux[sourceKey]
        );
        if (normalizedValue != null) {
          reuseSettings[targetKey] = typeof normalizedValue === "number" ? `${normalizedValue}` : normalizedValue;
        }
      }
      const hKeepAlivePeriod = normalizeXhttpIntegerValue(
        xmux.hKeepAlivePeriod
      );
      if (hKeepAlivePeriod != null) {
        reuseSettings["h-keep-alive-period"] = hKeepAlivePeriod;
      }
      return Object.keys(reuseSettings).length > 0 ? reuseSettings : void 0;
    };
    const toStringHeaderMap2 = (headers) => {
      if (!isPlainObject(headers)) {
        return void 0;
      }
      const parsedHeaders = {};
      for (const [key, value] of Object.entries(headers)) {
        if (typeof value === "string") {
          parsedHeaders[key] = value;
        }
      }
      return Object.keys(parsedHeaders).length > 0 ? parsedHeaders : void 0;
    };
    const cloneUnsupportedXhttpValue = (value) => {
      if (Array.isArray(value)) {
        return value.map(cloneUnsupportedXhttpValue);
      }
      if (isPlainObject(value)) {
        const clonedValue = {};
        for (const [key, entryValue] of Object.entries(value)) {
          clonedValue[key] = cloneUnsupportedXhttpValue(entryValue);
        }
        return clonedValue;
      }
      return value;
    };
    const compactUnsupportedXhttpValue = (value) => {
      if (Array.isArray(value)) {
        return value.map(compactUnsupportedXhttpValue).filter((entryValue) => entryValue !== void 0);
      }
      if (!isPlainObject(value)) {
        return value;
      }
      const compactedValue = {};
      for (const [key, entryValue] of Object.entries(value)) {
        const compactedEntryValue = compactUnsupportedXhttpValue(entryValue);
        if (compactedEntryValue !== void 0) {
          compactedValue[key] = compactedEntryValue;
        }
      }
      return Object.keys(compactedValue).length > 0 ? compactedValue : void 0;
    };
    const setUnsupportedXhttpField = (target, key, value) => {
      const normalizedValue = compactUnsupportedXhttpValue(
        cloneUnsupportedXhttpValue(value)
      );
      if (normalizedValue !== void 0) {
        target[key] = normalizedValue;
      }
    };
    const collectUnsupportedXhttpHeaders = (headers) => {
      if (headers == null) {
        return void 0;
      }
      if (!isPlainObject(headers)) {
        return cloneUnsupportedXhttpValue(headers);
      }
      const unsupportedHeaders = {};
      for (const [key, value] of Object.entries(headers)) {
        if (typeof value === "string") {
          continue;
        }
        setUnsupportedXhttpField(unsupportedHeaders, key, value);
      }
      return compactUnsupportedXhttpValue(unsupportedHeaders);
    };
    const isSupportedXmuxFieldValue = (key, value) => {
      if ([
        "maxConnections",
        "maxConcurrency",
        "cMaxReuseTimes",
        "hMaxRequestTimes",
        "hMaxReusableSecs"
      ].includes(key)) {
        return normalizeXhttpNonNegativeRange(value) != null;
      }
      if (key === "hKeepAlivePeriod") {
        return normalizeXhttpIntegerValue(value) != null;
      }
      return false;
    };
    const collectUnsupportedXmux = (xmux) => {
      if (xmux == null) {
        return void 0;
      }
      if (!isPlainObject(xmux)) {
        return cloneUnsupportedXhttpValue(xmux);
      }
      const unsupportedXmux = {};
      for (const [key, value] of Object.entries(xmux)) {
        if (isSupportedXmuxFieldValue(key, value)) {
          continue;
        }
        setUnsupportedXhttpField(unsupportedXmux, key, value);
      }
      return compactUnsupportedXhttpValue(unsupportedXmux);
    };
    const collectUnsupportedXhttpExtra = (extra) => {
      if (extra == null) {
        return void 0;
      }
      if (!isPlainObject(extra)) {
        return cloneUnsupportedXhttpValue(extra);
      }
      const unsupportedExtra = {};
      for (const [key, value] of Object.entries(extra)) {
        switch (key) {
          case "headers": {
            const unsupportedHeaders = collectUnsupportedXhttpHeaders(value);
            if (unsupportedHeaders !== void 0) {
              unsupportedExtra.headers = unsupportedHeaders;
            }
            break;
          }
          case "noGRPCHeader":
          case "xPaddingObfsMode":
            if (value !== true) {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "xPaddingBytes":
            if (normalizeXhttpStrictPositiveRangeString(value) == null) {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "xPaddingKey":
          case "xPaddingHeader":
          case "xPaddingPlacement":
          case "xPaddingMethod":
          case "uplinkHTTPMethod":
          case "sessionIDPlacement":
          case "sessionPlacement":
          case "sessionIDKey":
          case "sessionKey":
          case "seqPlacement":
          case "seqKey":
          case "uplinkDataPlacement":
          case "uplinkDataKey":
            if (typeof value !== "string") {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "sessionIDTable":
            if (typeof value !== "string") {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "uplinkChunkSize":
            if (normalizeXhttpNonNegativeRange(value) == null) {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "scMaxEachPostBytes":
            if (normalizeXhttpStrictPositiveRangeString(value) == null) {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "scMinPostsIntervalMs":
            if (normalizeXhttpPositiveRange(value) == null) {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "maxReceiveBufferPerStream":
            if (normalizeXhttpReceiveWindow(value) == null) {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "sessionIDLength":
            if (normalizeXhttpStrictPositiveRangeString(value) == null) {
              setUnsupportedXhttpField(
                unsupportedExtra,
                key,
                value
              );
            }
            break;
          case "xmux": {
            const unsupportedXmux = collectUnsupportedXmux(value);
            if (unsupportedXmux !== void 0) {
              unsupportedExtra.xmux = unsupportedXmux;
            }
            break;
          }
          default:
            setUnsupportedXhttpField(unsupportedExtra, key, value);
            break;
        }
      }
      return compactUnsupportedXhttpValue(unsupportedExtra);
    };
    const collectUnsupportedNestedXhttpSettings = (xhttpSettings) => {
      if (xhttpSettings == null) {
        return void 0;
      }
      if (!isPlainObject(xhttpSettings)) {
        return cloneUnsupportedXhttpValue(xhttpSettings);
      }
      const unsupportedXhttpSettings = {};
      if (Object.prototype.hasOwnProperty.call(xhttpSettings, "path") && !isNotBlank(xhttpSettings.path)) {
        setUnsupportedXhttpField(
          unsupportedXhttpSettings,
          "path",
          xhttpSettings.path
        );
      }
      if (Object.prototype.hasOwnProperty.call(xhttpSettings, "host") && !isNotBlank(xhttpSettings.host)) {
        setUnsupportedXhttpField(
          unsupportedXhttpSettings,
          "host",
          xhttpSettings.host
        );
      }
      if (Object.prototype.hasOwnProperty.call(xhttpSettings, "mode") && !isNotBlank(xhttpSettings.mode)) {
        setUnsupportedXhttpField(
          unsupportedXhttpSettings,
          "mode",
          xhttpSettings.mode
        );
      }
      const inlineExtra = {};
      for (const [key, value] of Object.entries(xhttpSettings)) {
        if (["path", "host", "mode", "extra"].includes(key)) {
          continue;
        }
        inlineExtra[key] = value;
      }
      const unsupportedInlineExtra = collectUnsupportedXhttpExtra(inlineExtra);
      if (isPlainObject(unsupportedInlineExtra)) {
        Object.assign(unsupportedXhttpSettings, unsupportedInlineExtra);
      }
      if (Object.prototype.hasOwnProperty.call(xhttpSettings, "extra")) {
        const unsupportedExtra = collectUnsupportedXhttpExtra(
          xhttpSettings.extra
        );
        if (unsupportedExtra !== void 0) {
          unsupportedXhttpSettings.extra = unsupportedExtra;
        }
      }
      return compactUnsupportedXhttpValue(unsupportedXhttpSettings);
    };
    const collectUnsupportedDownloadSettings = (downloadSettings) => {
      if (downloadSettings == null) {
        return void 0;
      }
      if (!isPlainObject(downloadSettings)) {
        return cloneUnsupportedXhttpValue(downloadSettings);
      }
      const unsupportedDownloadSettings = {};
      for (const [key, value] of Object.entries(downloadSettings)) {
        switch (key) {
          case "address":
            if (!isNotBlank(value)) {
              setUnsupportedXhttpField(
                unsupportedDownloadSettings,
                key,
                value
              );
            }
            break;
          case "port":
            if (normalizeXhttpIntegerValue(value, {
              allowNegative: false
            }) == null) {
              setUnsupportedXhttpField(
                unsupportedDownloadSettings,
                key,
                value
              );
            }
            break;
          case "security": {
            const normalizedSecurity = typeof value === "string" ? value.toLowerCase() : "";
            if (!["tls", "reality"].includes(normalizedSecurity)) {
              setUnsupportedXhttpField(
                unsupportedDownloadSettings,
                key,
                value
              );
            }
            break;
          }
          case "tlsSettings": {
            if (!isPlainObject(value)) {
              setUnsupportedXhttpField(
                unsupportedDownloadSettings,
                key,
                value
              );
              break;
            }
            const unsupportedTlsSettings = {};
            const hasSupportedEchConfigList = isSupportedXrayEchConfigList(value.echConfigList);
            for (const [tlsKey, tlsValue] of Object.entries(
              value
            )) {
              switch (tlsKey) {
                case "serverName":
                case "fingerprint":
                  if (!isNotBlank(tlsValue)) {
                    setUnsupportedXhttpField(
                      unsupportedTlsSettings,
                      tlsKey,
                      tlsValue
                    );
                  }
                  break;
                case "echConfigList":
                  if (!isSupportedXrayEchConfigList(tlsValue)) {
                    setUnsupportedXhttpField(
                      unsupportedTlsSettings,
                      tlsKey,
                      tlsValue
                    );
                  }
                  break;
                case "echForceQuery":
                  if (!hasSupportedEchConfigList || !isSupportedXrayEchForceQuery(tlsValue)) {
                    setUnsupportedXhttpField(
                      unsupportedTlsSettings,
                      tlsKey,
                      tlsValue
                    );
                  }
                  break;
                case "echSockopt":
                  if (!hasSupportedEchConfigList || !isPlainObject(tlsValue)) {
                    setUnsupportedXhttpField(
                      unsupportedTlsSettings,
                      tlsKey,
                      tlsValue
                    );
                  }
                  break;
                case "alpn":
                  if (!(Array.isArray(tlsValue) && tlsValue.length > 0 && tlsValue.every(
                    (item) => typeof item === "string" && item !== ""
                  ))) {
                    setUnsupportedXhttpField(
                      unsupportedTlsSettings,
                      tlsKey,
                      tlsValue
                    );
                  }
                  break;
                case "allowInsecure":
                  if (tlsValue !== true) {
                    setUnsupportedXhttpField(
                      unsupportedTlsSettings,
                      tlsKey,
                      tlsValue
                    );
                  }
                  break;
                default:
                  setUnsupportedXhttpField(
                    unsupportedTlsSettings,
                    tlsKey,
                    tlsValue
                  );
                  break;
              }
            }
            const compactedTlsSettings = compactUnsupportedXhttpValue(
              unsupportedTlsSettings
            );
            if (compactedTlsSettings !== void 0) {
              unsupportedDownloadSettings.tlsSettings = compactedTlsSettings;
            }
            break;
          }
          case "realitySettings": {
            if (!isPlainObject(value)) {
              setUnsupportedXhttpField(
                unsupportedDownloadSettings,
                key,
                value
              );
              break;
            }
            const unsupportedRealitySettings = {};
            for (const [realityKey, realityValue] of Object.entries(
              value
            )) {
              switch (realityKey) {
                case "publicKey":
                case "shortId":
                case "serverName":
                case "fingerprint":
                  if (!isNotBlank(realityValue)) {
                    setUnsupportedXhttpField(
                      unsupportedRealitySettings,
                      realityKey,
                      realityValue
                    );
                  }
                  break;
                default:
                  setUnsupportedXhttpField(
                    unsupportedRealitySettings,
                    realityKey,
                    realityValue
                  );
                  break;
              }
            }
            const compactedRealitySettings = compactUnsupportedXhttpValue(
              unsupportedRealitySettings
            );
            if (compactedRealitySettings !== void 0) {
              unsupportedDownloadSettings.realitySettings = compactedRealitySettings;
            }
            break;
          }
          case "xhttpSettings": {
            const unsupportedXhttpSettings = collectUnsupportedNestedXhttpSettings(value);
            if (unsupportedXhttpSettings !== void 0) {
              unsupportedDownloadSettings.xhttpSettings = unsupportedXhttpSettings;
            }
            break;
          }
          case "network": {
            const normalizedNetwork = typeof value === "string" ? value.toLowerCase() : "";
            if (normalizedNetwork !== "xhttp" && normalizedNetwork !== "splithttp") {
              setUnsupportedXhttpField(
                unsupportedDownloadSettings,
                key,
                value
              );
            }
            break;
          }
          default:
            setUnsupportedXhttpField(
              unsupportedDownloadSettings,
              key,
              value
            );
            break;
        }
      }
      return compactUnsupportedXhttpValue(unsupportedDownloadSettings);
    };
    const collectUnsupportedRootXhttpExtra = (extra, { parsedDownloadSettings } = {}) => {
      if (!isPlainObject(extra)) {
        return void 0;
      }
      const {
        downloadSettings: rawDownloadSettings,
        ...rootInlineExtra
      } = extra;
      const unsupportedExtra = collectUnsupportedXhttpExtra(rootInlineExtra) || {};
      if (Object.prototype.hasOwnProperty.call(extra, "downloadSettings")) {
        const unsupportedDownloadSettings = collectUnsupportedDownloadSettings(rawDownloadSettings);
        if (unsupportedDownloadSettings !== void 0) {
          unsupportedExtra.downloadSettings = unsupportedDownloadSettings;
        }
      }
      return compactUnsupportedXhttpValue(unsupportedExtra);
    };
    const applyXhttpExtraFields = (target, extra) => {
      if (!isPlainObject(target) || !isPlainObject(extra)) {
        return;
      }
      const parsedHeaders = toStringHeaderMap2(extra.headers);
      if (parsedHeaders) {
        const headers = { ...target.headers || {} };
        for (const [key, value] of Object.entries(parsedHeaders)) {
          if (/^host$/i.test(key)) {
            if (!Object.prototype.hasOwnProperty.call(
              headers,
              "Host"
            ) && !Object.prototype.hasOwnProperty.call(
              headers,
              "host"
            )) {
              headers.Host = value;
            }
            continue;
          }
          headers[key] = value;
        }
        if (Object.keys(headers).length > 0) {
          target.headers = headers;
        }
      }
      if (extra.noGRPCHeader === true) {
        target["no-grpc-header"] = true;
      }
      const xPaddingBytes = normalizeXhttpStrictPositiveRangeString(
        extra.xPaddingBytes
      );
      if (xPaddingBytes != null) {
        target["x-padding-bytes"] = xPaddingBytes;
      }
      if (extra.xPaddingObfsMode === true) {
        target["x-padding-obfs-mode"] = true;
      }
      if (isNotBlank(extra.xPaddingKey)) {
        target["x-padding-key"] = extra.xPaddingKey;
      }
      if (isNotBlank(extra.xPaddingHeader)) {
        target["x-padding-header"] = extra.xPaddingHeader;
      }
      if (isNotBlank(extra.xPaddingPlacement)) {
        target["x-padding-placement"] = extra.xPaddingPlacement;
      }
      if (isNotBlank(extra.xPaddingMethod)) {
        target["x-padding-method"] = extra.xPaddingMethod;
      }
      if (isNotBlank(extra.uplinkHTTPMethod)) {
        target["uplink-http-method"] = extra.uplinkHTTPMethod;
      }
      if (isNotBlank(extra.sessionIDPlacement)) {
        target["session-placement"] = extra.sessionIDPlacement;
      } else if (isNotBlank(extra.sessionPlacement)) {
        target["session-placement"] = extra.sessionPlacement;
      }
      if (isNotBlank(extra.sessionIDKey)) {
        target["session-key"] = extra.sessionIDKey;
      } else if (isNotBlank(extra.sessionKey)) {
        target["session-key"] = extra.sessionKey;
      }
      if (typeof extra.sessionIDTable === "string") {
        target["session-table"] = extra.sessionIDTable;
      }
      const sessionIDLength = normalizeXhttpStrictPositiveRangeString(
        extra.sessionIDLength
      );
      if (sessionIDLength != null) {
        target["session-length"] = sessionIDLength;
      }
      if (isNotBlank(extra.seqPlacement)) {
        target["seq-placement"] = extra.seqPlacement;
      }
      if (isNotBlank(extra.seqKey)) {
        target["seq-key"] = extra.seqKey;
      }
      if (isNotBlank(extra.uplinkDataPlacement)) {
        target["uplink-data-placement"] = extra.uplinkDataPlacement;
      }
      if (isNotBlank(extra.uplinkDataKey)) {
        target["uplink-data-key"] = extra.uplinkDataKey;
      }
      const uplinkChunkSize = normalizeXhttpNonNegativeRange(
        extra.uplinkChunkSize
      );
      if (uplinkChunkSize != null) {
        target["uplink-chunk-size"] = uplinkChunkSize;
      }
      const scMaxEachPostBytes = normalizeXhttpStrictPositiveRangeValue(
        extra.scMaxEachPostBytes
      );
      if (scMaxEachPostBytes != null) {
        target["sc-max-each-post-bytes"] = scMaxEachPostBytes;
      }
      const scMinPostsIntervalMs = normalizeXhttpPositiveRange(
        extra.scMinPostsIntervalMs
      );
      if (scMinPostsIntervalMs != null) {
        target["sc-min-posts-interval-ms"] = scMinPostsIntervalMs;
      }
      const receiveWindow = normalizeXhttpReceiveWindow(
        extra.maxReceiveBufferPerStream
      );
      if (receiveWindow != null) {
        target["max-receive-buffer-per-stream"] = receiveWindow;
      }
      const reuseSettings = mapXmuxToReuseSettings(extra.xmux);
      if (reuseSettings) {
        target["reuse-settings"] = reuseSettings;
      }
    };
    const parseDownloadSettings = (downloadSettings) => {
      if (!isPlainObject(downloadSettings)) {
        return void 0;
      }
      const parsedDownloadSettings = {};
      const downloadNetwork = typeof downloadSettings.network === "string" ? downloadSettings.network.toLowerCase() : "";
      if (downloadNetwork === "xhttp" || downloadNetwork === "splithttp") {
        parsedDownloadSettings.network = "xhttp";
      }
      if (isNotBlank(downloadSettings.address)) {
        parsedDownloadSettings.server = downloadSettings.address;
      }
      const parsedPort = normalizeXhttpIntegerValue(
        downloadSettings.port,
        {
          allowNegative: false
        }
      );
      if (parsedPort != null) {
        parsedDownloadSettings.port = parsedPort;
      }
      const downloadSecurity = typeof downloadSettings.security === "string" ? downloadSettings.security.toLowerCase() : "";
      if (downloadSecurity === "tls" || downloadSecurity === "reality") {
        parsedDownloadSettings.tls = true;
      }
      if (isPlainObject(downloadSettings.tlsSettings)) {
        if (isNotBlank(downloadSettings.tlsSettings.serverName)) {
          parsedDownloadSettings.servername = downloadSettings.tlsSettings.serverName;
        }
        if (isNotBlank(downloadSettings.tlsSettings.fingerprint)) {
          parsedDownloadSettings["client-fingerprint"] = downloadSettings.tlsSettings.fingerprint;
        }
        if (Array.isArray(downloadSettings.tlsSettings.alpn) && downloadSettings.tlsSettings.alpn.length > 0 && downloadSettings.tlsSettings.alpn.every(
          (item) => typeof item === "string" && item !== ""
        )) {
          parsedDownloadSettings.alpn = downloadSettings.tlsSettings.alpn;
        }
        if (downloadSettings.tlsSettings.allowInsecure === true) {
          parsedDownloadSettings["skip-cert-verify"] = true;
        }
        const echOpts2 = buildMihomoEchOptsFromXrayFields({
          echConfigList: downloadSettings.tlsSettings.echConfigList,
          echForceQuery: downloadSettings.tlsSettings.echForceQuery,
          echSockopt: downloadSettings.tlsSettings.echSockopt
        });
        if (echOpts2) {
          parsedDownloadSettings["ech-opts"] = echOpts2;
        }
      }
      let realityOpts;
      if (isPlainObject(downloadSettings.realitySettings)) {
        realityOpts = {};
        if (isNotBlank(downloadSettings.realitySettings.publicKey)) {
          realityOpts["public-key"] = downloadSettings.realitySettings.publicKey;
        }
        if (isNotBlank(downloadSettings.realitySettings.shortId)) {
          realityOpts["short-id"] = downloadSettings.realitySettings.shortId;
        }
        if (isNotBlank(downloadSettings.realitySettings.serverName)) {
          parsedDownloadSettings.servername = downloadSettings.realitySettings.serverName;
        }
        if (isNotBlank(downloadSettings.realitySettings.fingerprint)) {
          parsedDownloadSettings["client-fingerprint"] = downloadSettings.realitySettings.fingerprint;
        }
      }
      if (downloadSecurity === "reality") {
        parsedDownloadSettings["reality-opts"] = realityOpts || {};
      } else if (realityOpts && Object.keys(realityOpts).length > 0) {
        parsedDownloadSettings["reality-opts"] = realityOpts;
      }
      if (isPlainObject(downloadSettings.xhttpSettings)) {
        if (isNotBlank(downloadSettings.xhttpSettings.path)) {
          parsedDownloadSettings.path = downloadSettings.xhttpSettings.path;
        }
        if (isNotBlank(downloadSettings.xhttpSettings.host)) {
          parsedDownloadSettings.host = downloadSettings.xhttpSettings.host;
        }
        if (isNotBlank(downloadSettings.xhttpSettings.mode)) {
          parsedDownloadSettings.mode = downloadSettings.xhttpSettings.mode;
        }
        applyXhttpExtraFields(
          parsedDownloadSettings,
          downloadSettings.xhttpSettings
        );
        if (isPlainObject(downloadSettings.xhttpSettings.extra)) {
          applyXhttpExtraFields(
            parsedDownloadSettings,
            downloadSettings.xhttpSettings.extra
          );
        }
      }
      return Object.keys(parsedDownloadSettings).length > 0 ? parsedDownloadSettings : void 0;
    };
    line = line.split(`${protocol}://`)[1];
    let parsed = /^(.*?)@(.*?):(\d+)\/?(\?(.*?))?(?:#(.*?))?$/.exec(line);
    const hasBase64Address = !parsed;
    if (hasBase64Address) {
      let [_8, base64, other] = /^(.*?)(\?.*?$)/.exec(line);
      line = `${Base64.decode(base64)}${other}`;
      parsed = /^(.*?)@(.*?):(\d+)\/?(\?(.*?))?(?:#(.*?))?$/.exec(line);
    }
    let [__, uuid, server, port, ___, addons = "", name2] = parsed;
    if (hasBase64Address) {
      uuid = uuid.replace(/^.*?:/g, "");
    }
    port = parseInt(`${port}`, 10);
    uuid = decodeURIComponent(uuid);
    if (name2 != null) {
      name2 = decodeURIComponent(name2);
    }
    const proxy = {
      type: protocol,
      name: name2,
      server,
      port,
      uuid,
      udp: true
    };
    const params = {};
    for (const addon of addons.split("&")) {
      if (addon) {
        const [key, ...value] = addon.split("=");
        params[key] = decodeURIComponent(value.join("="));
      }
    }
    proxy.name = name2 ?? params.remarks ?? params.remark ?? `${protocol === "vmess" ? "VMess" : "VLESS"} ${server}:${port}`;
    const legacyTLS = /TRUE|1/i.test(params.tls);
    proxy.tls = params.security && params.security !== "none";
    if (legacyTLS && (hasBase64Address || params.security == null)) {
      proxy.tls = true;
    }
    if (params.pbk || hasBase64Address && legacyTLS && params.security == null) {
      params.security = "reality";
    }
    proxy.sni = params.sni || params.peer;
    proxy.flow = params.flow;
    if (!proxy.flow && params.xtls) {
      const flow = [void 0, "xtls-rprx-direct", "xtls-rprx-vision"][params.xtls];
      if (flow) {
        proxy.flow = flow;
      }
    }
    proxy["client-fingerprint"] = params.fp ?? params["client-fingerprint"] ?? params.fingerprint;
    proxy.alpn = params.alpn ? params.alpn.split(",") : void 0;
    proxy["skip-cert-verify"] = /(TRUE)|1/i.test(params.allowInsecure) || protocol === "vless" && params.allowInsecure == null && params.insecure === "1";
    proxy._echConfigList = getIfPresent(params.ech);
    const echOpts = buildMihomoEchOptsFromXrayFields({
      echConfigList: params.ech
    });
    if (echOpts) {
      proxy["ech-opts"] = echOpts;
    }
    proxy["tls-fingerprint"] = getIfPresent(params.pcs);
    proxy._vcn = params.vcn?.split(",").map((name3) => name3.trim()).filter(Boolean);
    proxy["name-cert-verify"] = proxy._vcn?.[0];
    proxy._h2 = /(TRUE)|1/i.test(params.h2);
    switch (`${params.packetEncoding || ""}`.trim().toLowerCase()) {
      case "none":
        proxy["packet-encoding"] = "";
        break;
      case "packet":
        proxy["packet-encoding"] = "packetaddr";
        break;
      default:
        proxy["packet-encoding"] = "xudp";
        break;
    }
    if (["reality"].includes(params.security)) {
      const opts = {};
      if (params.pbk) {
        opts["public-key"] = params.pbk;
        const mlkem = params["support-x25519mlkem768"];
        if (["1", "t", "T", "true", "TRUE", "True"].includes(mlkem)) {
          opts["support-x25519mlkem768"] = true;
        }
      }
      if (params.sid) {
        opts["short-id"] = params.sid;
      }
      if (params.spx) {
        opts["_spider-x"] = params.spx;
      }
      if (Object.keys(opts).length > 0) {
        proxy[`${params.security}-opts`] = opts;
      }
    }
    let httpupgrade = false;
    proxy.network = params.type || "tcp";
    if (proxy.network === "tcp" && params.headerType === "http") {
      proxy.network = "http";
    } else if (proxy.network === "http") {
      proxy.network = "h2";
    } else if (proxy.network === "httpupgrade") {
      proxy.network = "ws";
      httpupgrade = true;
    }
    const legacyObfs = !params.type && params.obfs;
    if (legacyObfs) {
      proxy.network = legacyObfs;
      if (["none"].includes(proxy.network)) {
        proxy.network = "tcp";
      }
    }
    if (["websocket"].includes(proxy.network)) {
      proxy.network = "ws";
    } else if (protocol === "vless" && proxy.network === "splithttp") {
      proxy.network = "xhttp";
    }
    if (proxy.network && !["tcp", "none"].includes(proxy.network)) {
      const opts = {};
      let pathEarlyData = "";
      const host = params.host ?? params.obfsParam;
      if (host) {
        if (params.obfsParam) {
          try {
            const parsed2 = JSON.parse(host);
            opts.headers = parsed2;
          } catch (e) {
            opts.headers = { Host: host };
          }
        } else {
          opts.headers = { Host: host };
        }
        if (["xhttp"].includes(proxy.network) && opts.headers?.Host) {
          opts.host = opts.headers.Host;
          delete opts.headers.Host;
          if (Object.keys(opts.headers).length === 0) {
            delete opts.headers;
          }
        }
        const h2Host = opts.headers?.Host ?? opts.headers?.host;
        if (["h2"].includes(proxy.network) && h2Host) {
          opts.host = splitURIHostList(h2Host);
          delete opts.headers.Host;
          delete opts.headers.host;
          if (Object.keys(opts.headers).length === 0) {
            delete opts.headers;
          }
        }
      }
      if (params.serviceName) {
        opts[`${proxy.network}-service-name`] = params.serviceName;
      } else if ((hasBase64Address || legacyObfs) && params.path) {
        if (!["ws", "http", "h2", "xhttp"].includes(proxy.network)) {
          opts[`${proxy.network}-service-name`] = params.path;
          delete params.path;
        }
      }
      if (params.path) {
        let transportPath = params.path;
        if (proxy.network === "ws") {
          const extracted = extractEarlyDataFromPath(transportPath);
          transportPath = extracted.path;
          pathEarlyData = extracted.ed;
        }
        opts.path = transportPath;
      } else if (proxy.network === "h2") {
        opts.path = "/";
      }
      if (proxy.network === "http" && params.method) {
        opts.method = params.method;
      }
      if (["grpc"].includes(proxy.network)) {
        opts["_grpc-type"] = params.mode || "gun";
        if (params.authority) {
          opts["_grpc-authority"] = params.authority;
        }
      }
      if (httpupgrade) {
        opts["v2ray-http-upgrade"] = true;
      }
      const earlyDataRaw = pathEarlyData || params.ed;
      if (earlyDataRaw) {
        const maxEarlyData = parseEarlyDataSize(earlyDataRaw);
        if (httpupgrade) {
          opts["v2ray-http-upgrade-fast-open"] = true;
          opts["_v2ray-http-upgrade-ed"] = `${earlyDataRaw}`;
        } else if (proxy.network === "ws") {
          opts["max-early-data"] = maxEarlyData;
          opts["early-data-header-name"] = params.eh || "Sec-WebSocket-Protocol";
        }
      }
      if (params.eh && (proxy.network === "ws" || httpupgrade)) {
        opts["early-data-header-name"] = params.eh;
      }
      if (Object.keys(opts).length > 0) {
        proxy[`${proxy.network}-opts`] = opts;
      }
      if (proxy.network === "kcp") {
        if (params.seed) {
          proxy.seed = params.seed;
        }
        proxy.headerType = params.headerType || "none";
      }
      if (params.extra && !["xhttp"].includes(proxy.network)) {
        proxy._extra = params.extra;
      }
      if (["xhttp"].includes(proxy.network)) {
        let extra = {};
        let invalidRawExtra;
        try {
          extra = params.extra ? JSON.parse(params.extra) : {};
        } catch (e) {
          app_default.error(
            `Failed to parse extra field as JSON: ${params.extra}`
          );
          invalidRawExtra = params.extra;
        }
        const xhttpOpts = {
          ...proxy[`${proxy.network}-opts`] || {}
        };
        if (params.mode) {
          xhttpOpts.mode = params.mode;
        }
        applyXhttpExtraFields(xhttpOpts, extra);
        const downloadSettings = parseDownloadSettings(
          extra?.downloadSettings
        );
        if (downloadSettings) {
          xhttpOpts["download-settings"] = downloadSettings;
        }
        if (Object.keys(xhttpOpts).length > 0) {
          proxy[`${proxy.network}-opts`] = xhttpOpts;
        }
        if (invalidRawExtra != null) {
          proxy._extra = invalidRawExtra;
        }
        const unsupportedExtra = collectUnsupportedRootXhttpExtra(
          extra,
          {
            parsedDownloadSettings: downloadSettings
          }
        );
        if (unsupportedExtra) {
          proxy._extra_unsupported = unsupportedExtra;
        }
      } else if (params.mode) {
        proxy._mode = params.mode;
      }
    }
    if (protocol === "vmess") {
      proxy.cipher = normalizeVmessSecurity(params.encryption);
      proxy.alterId = 0;
      delete proxy.flow;
    } else if (params.encryption) {
      proxy.encryption = params.encryption;
    }
    if (params.pqv) {
      proxy._pqv = params.pqv;
    }
    if (params.fm) {
      try {
        const finalmask = JSON.parse(params.fm);
        proxy._finalmask = isPlainObject(finalmask) ? finalmask : params.fm;
      } catch (e) {
        proxy._finalmask = params.fm;
      }
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_AnyTLS() {
  const name = "URI AnyTLS Parser";
  const test = (line) => {
    return /^anytls:\/\//.test(line);
  };
  const parse2 = (line) => {
    const parsed = URI_VLESS().parse(line.replace("anytls", "vless"));
    line = line.split(/anytls:\/\//)[1];
    let [__, password, server, port, addons = "", name2] = /^(.*?)@(.*?)(?::(\d+))?\/?(?:\?(.*?))?(?:#(.*?))?$/.exec(line);
    port = parseInt(`${port}`, 10);
    if (isNaN(port)) {
      port = 443;
    }
    password = decodeURIComponent(password);
    if (name2 != null) {
      name2 = decodeURIComponent(name2);
    }
    name2 = name2 ?? `AnyTLS ${server}:${port}`;
    const proxy = {
      ...parsed,
      uuid: void 0,
      type: "anytls",
      name: name2,
      server,
      port,
      password
    };
    for (const addon of addons.split("&")) {
      if (addon) {
        let [key, value] = addon.split("=");
        key = key.replace(/_/g, "-");
        value = decodeURIComponent(value);
        if (["alpn"].includes(key)) {
          proxy[key] = value ? value.split(",") : void 0;
        } else if (["insecure"].includes(key)) {
          proxy["skip-cert-verify"] = /(TRUE)|1/i.test(value);
        } else if (["udp"].includes(key)) {
          proxy[key] = /(TRUE)|1/i.test(value);
        } else if (!Object.keys(proxy).includes(key)) {
          proxy[key] = value;
        }
      }
    }
    if (["tcp"].includes(proxy.network) && !proxy["reality-opts"]) {
      delete proxy.network;
      delete proxy.security;
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_Mieru() {
  const name = "URI Mieru Parser";
  const test = (line) => /^mierus:\/\//i.test(line);
  const parse2 = (line) => {
    const { content, fragment } = splitURIFragment(line);
    const match = /^mierus:\/\/([^:@/?]+):([^@/?]+)@(\[[^\]]+\]|[^:/?@\s]+)\/?\?(.+)$/i.exec(
      content
    );
    if (!match) throw new Error("Invalid Mieru URI");
    const [, username, password, server, query] = match;
    const params = /* @__PURE__ */ new Map();
    for (const part of query.split("&")) {
      const { key, value } = splitQueryPart(part);
      if (!params.has(key)) params.set(key, []);
      params.get(key).push(value);
    }
    const ports = params.get("port") || [];
    const protocols = params.get("protocol") ?? params.get("transport") ?? [];
    if (ports.length === 0 || ports.length !== protocols.length) {
      throw new Error("Mieru URI requires matching ports and protocols");
    }
    const baseName = fragment || params.get("profile")?.[0] || server;
    const proxy = {
      type: "mieru",
      server,
      username: decodeURIComponent(username),
      password: decodeURIComponent(password)
    };
    for (const key of [
      "multiplexing",
      "handshake-mode",
      "traffic-pattern"
    ]) {
      const value = params.get(key)?.[0];
      if (value) proxy[key] = value;
    }
    return ports.map((port, index) => {
      const transport = protocols[index].toUpperCase();
      const [, first, last = first] = /^(\d+)(?:-(\d+))?$/.exec(port) || [];
      const start = Number(first);
      const end = Number(last);
      if (!(1 <= start && start <= end && end <= 65535) || transport !== "TCP" && transport !== "UDP") {
        throw new Error("Invalid Mieru port binding");
      }
      const binding = {
        ...proxy,
        name: ports.length === 1 ? baseName : `${baseName}:${port}/${transport}`,
        transport
      };
      if (port.includes("-")) binding["port-range"] = port;
      else binding.port = start;
      return binding;
    });
  };
  return { name, test, parse: parse2 };
}
function URI_Hysteria2() {
  const name = "URI Hysteria2 Parser";
  const test = (line) => {
    return /^(hysteria2|hy2):\/\//.test(line);
  };
  const parse2 = (line) => {
    line = line.split(/(hysteria2|hy2):\/\//)[2];
    let ports;
    let [
      __,
      password,
      server,
      ___,
      port,
      ____,
      _____,
      ______,
      _______,
      ________,
      addons = "",
      name2
    ] = /^(.*?)@(.*?)(:((\d+(-\d+)?)([,;]\d+(-\d+)?)*))?\/?(\?(.*?))?(?:#(.*?))?$/.exec(
      line
    );
    if (/^\d+$/.test(port)) {
      port = parseInt(`${port}`, 10);
      if (isNaN(port)) {
        port = 443;
      }
    } else if (port) {
      ports = port;
      port = getRandomPort(ports);
    } else {
      port = 443;
    }
    password = decodeURIComponent(password);
    if (name2 != null) {
      name2 = decodeURIComponent(name2);
    }
    name2 = name2 ?? `Hysteria2 ${server}:${port}`;
    const proxy = {
      type: "hysteria2",
      name: name2,
      server,
      port,
      ports,
      password
    };
    const params = {};
    for (const addon of addons.split("&")) {
      if (addon) {
        const [key, valueRaw] = addon.split("=");
        let value = valueRaw;
        value = decodeURIComponent(valueRaw);
        params[key] = value;
      }
    }
    proxy.sni = params.sni;
    if (!proxy.sni && params.peer) {
      proxy.sni = params.peer;
    }
    if (params.obfs && params.obfs !== "none") {
      proxy.obfs = params.obfs;
    }
    if (params.mport) {
      proxy.ports = params.mport;
    }
    proxy["obfs-password"] = params["obfs-password"];
    proxy["skip-cert-verify"] = /(TRUE)|1/i.test(params.insecure);
    proxy.tfo = /(TRUE)|1/i.test(params.fastopen);
    proxy["tls-fingerprint"] = params.pinSHA256;
    let hop_interval = params["hop-interval"] || params["hop_interval"];
    if (hop_interval != null) {
      proxy["hop-interval"] = hop_interval;
    }
    let keepalive = params["keepalive"];
    if (/^\d+$/.test(keepalive)) {
      proxy["keepalive"] = parseInt(`${keepalive}`, 10);
    }
    if (params.upmbps) {
      proxy.up = params.upmbps;
    }
    if (params.downmbps) {
      proxy.down = params.downmbps;
    }
    const echOpts = buildMihomoEchOptsFromXrayFields({
      echConfigList: params.ech
    });
    if (echOpts) {
      proxy["ech-opts"] = echOpts;
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_Hysteria() {
  const name = "URI Hysteria Parser";
  const test = (line) => {
    return /^(hysteria|hy):\/\//.test(line);
  };
  const parse2 = (line) => {
    line = line.split(/(hysteria|hy):\/\//)[2];
    let [__, server, ___, port, ____, addons = "", name2] = /^(.*?)(:(\d+))?\/?(\?(.*?))?(?:#(.*?))?$/.exec(line);
    port = parseInt(`${port}`, 10);
    if (isNaN(port)) {
      port = 443;
    }
    if (name2 != null) {
      name2 = decodeURIComponent(name2);
    }
    name2 = name2 ?? `Hysteria ${server}:${port}`;
    const proxy = {
      type: "hysteria",
      name: name2,
      server,
      port
    };
    const params = {};
    for (const addon of addons.split("&")) {
      if (addon) {
        let [key, value] = addon.split("=");
        key = key.replace(/_/, "-");
        value = decodeURIComponent(value);
        if (["alpn"].includes(key)) {
          proxy[key] = value ? value.split(",") : void 0;
        } else if (["insecure"].includes(key)) {
          proxy["skip-cert-verify"] = /(TRUE)|1/i.test(value);
        } else if (["auth"].includes(key)) {
          proxy["auth-str"] = value;
        } else if (["mport"].includes(key)) {
          proxy["ports"] = value;
        } else if (["obfsParam"].includes(key)) {
          proxy["obfs"] = value;
        } else if (["upmbps"].includes(key)) {
          proxy["up"] = value;
        } else if (["downmbps"].includes(key)) {
          proxy["down"] = value;
        } else if (["obfs"].includes(key)) {
          proxy["_obfs"] = value || "";
        } else if (["fast-open", "peer"].includes(key)) {
          params[key] = value;
        } else if (!Object.keys(proxy).includes(key)) {
          proxy[key] = value;
        }
      }
    }
    if (!proxy.sni && params.peer) {
      proxy.sni = params.peer;
    }
    if (!proxy["fast-open"] && params.fastopen) {
      proxy["fast-open"] = true;
    }
    if (!proxy.protocol) {
      proxy.protocol = "udp";
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_TUIC() {
  const name = "URI TUIC Parser";
  const test = (line) => {
    return /^tuic:\/\//.test(line);
  };
  const parse2 = (line) => {
    line = line.split(/tuic:\/\//)[1];
    let [__, auth, server, port, addons = "", name2] = /^(.*?)@(.*?)(?::(\d+))?\/?(?:\?(.*?))?(?:#(.*?))?$/.exec(line);
    auth = decodeURIComponent(auth);
    let [uuid, ...passwordParts] = auth.split(":");
    let password = passwordParts.join(":");
    port = parseInt(`${port}`, 10);
    if (isNaN(port)) {
      port = 443;
    }
    password = decodeURIComponent(password);
    if (name2 != null) {
      name2 = decodeURIComponent(name2);
    }
    name2 = name2 ?? `TUIC ${server}:${port}`;
    const proxy = {
      type: "tuic",
      name: name2,
      server,
      port,
      password,
      uuid
    };
    for (const addon of addons.split("&")) {
      if (addon) {
        let [key, value] = addon.split("=");
        key = key.replace(/_/g, "-");
        value = decodeURIComponent(value);
        if (["alpn"].includes(key)) {
          proxy[key] = value ? value.split(",") : void 0;
        } else if (["allow-insecure", "insecure"].includes(key)) {
          proxy["skip-cert-verify"] = /(TRUE)|1/i.test(value);
        } else if (["fast-open"].includes(key)) {
          proxy.tfo = true;
        } else if (["disable-sni", "reduce-rtt"].includes(key)) {
          proxy[key] = /(TRUE)|1/i.test(value);
        } else if (key === "congestion-control") {
          proxy["congestion-controller"] = value;
          delete proxy[key];
        } else if (!Object.keys(proxy).includes(key)) {
          proxy[key] = value;
        }
      }
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_WireGuard() {
  const name = "URI WireGuard Parser";
  const test = (line) => {
    return /^(wireguard|wg):\/\//.test(line);
  };
  const parse2 = (line) => {
    line = line.split(/(wireguard|wg):\/\//)[2];
    let [
      __,
      ___,
      privateKey,
      server,
      ____,
      port,
      _____,
      addons = "",
      name2
    ] = /^((.*?)@)?(.*?)(:(\d+))?\/?(\?(.*?))?(?:#(.*?))?$/.exec(line);
    port = parseInt(`${port}`, 10);
    if (isNaN(port)) {
      port = 51820;
    }
    privateKey = decodeURIComponent(privateKey);
    if (name2 != null) {
      name2 = decodeURIComponent(name2);
    }
    name2 = name2 ?? `WireGuard ${server}:${port}`;
    const proxy = {
      type: "wireguard",
      name: name2,
      server,
      port,
      "private-key": privateKey,
      udp: true
    };
    for (const addon of addons.split("&")) {
      if (addon) {
        const equalIndex = addon.indexOf("=");
        let key;
        let value;
        if (equalIndex === -1) {
          key = addon;
          value = "";
        } else {
          key = addon.slice(0, equalIndex);
          value = addon.slice(equalIndex + 1);
        }
        key = key.replace(/_/, "-");
        value = decodeURIComponent(value);
        if (["reserved"].includes(key)) {
          const parsed = value.split(",").map((i) => parseInt(i.trim(), 10)).filter((i) => Number.isInteger(i));
          if (parsed.length === 3) {
            proxy[key] = parsed;
          }
        } else if (["address", "ip"].includes(key)) {
          value.split(",").map((i) => {
            const parsed = parseWireGuardURIAddressValue(i);
            if (!parsed) return;
            if (parsed.family === "ipv4") {
              proxy.ip = parsed.address;
              if (typeof parsed.cidr !== "undefined") {
                proxy["ip-cidr"] = parsed.cidr;
              }
            } else if (parsed.family === "ipv6") {
              proxy.ipv6 = parsed.address;
              if (typeof parsed.cidr !== "undefined") {
                proxy["ipv6-cidr"] = parsed.cidr;
              }
            }
          });
        } else if (["mtu"].includes(key)) {
          const parsed = parseInt(value.trim(), 10);
          if (Number.isInteger(parsed)) {
            proxy[key] = parsed;
          }
        } else if (/publickey/i.test(key)) {
          proxy["public-key"] = value;
        } else if (/privatekey/i.test(key)) {
          proxy["private-key"] = value;
        } else if (/^presharedkey$/i.test(key)) {
          proxy["preshared-key"] = value;
        } else if (["udp"].includes(key)) {
          proxy[key] = /(TRUE)|1/i.test(value);
        } else if (![...Object.keys(proxy), "flag"].includes(key)) {
          proxy[key] = value;
        }
      }
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function URI_Trojan() {
  const name = "URI Trojan Parser";
  const test = (line) => {
    return /^trojan:\/\//.test(line);
  };
  const parse2 = (line) => {
    let [newLine, name2] = line.split(/#(.+)/, 2);
    const matched = /^(trojan:\/\/.*?@.*?)(:(\d+))?\/?(\?.*?)?$/.exec(
      newLine
    );
    const port = matched?.[2];
    if (!port) {
      newLine = newLine.replace(matched[1], `${matched[1]}:443`);
    }
    const parser5 = getParser4();
    const proxy = parser5.parse(newLine);
    if (isNotBlank(name2)) {
      try {
        proxy.name = decodeURIComponent(name2);
      } catch (e) {
        console.log(e);
      }
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function Clash_All() {
  const name = "Clash Parser";
  const test = (line) => {
    let proxy;
    try {
      proxy = JSON5.parse(line);
    } catch (e) {
      proxy = yaml_default.parse(line);
    }
    return !!proxy?.type;
  };
  const parse2 = (line) => {
    let proxy;
    try {
      proxy = JSON5.parse(line);
    } catch (e) {
      proxy = yaml_default.parse(line);
    }
    if (![
      "zerotier",
      "shadowquic",
      "gost-relay",
      "openvpn",
      "tailscale",
      "easytier",
      "tsubasa",
      "trusttunnel",
      "h2-connect",
      "naive",
      "anytls",
      "mieru",
      "masque",
      "masque-surge",
      "sudoku",
      "juicity",
      "ss",
      "ssr",
      "vmess",
      "socks5",
      "http",
      "snell",
      "trojan",
      "tuic",
      "vless",
      "hysteria",
      "hysteria2",
      "wireguard",
      "ssh",
      "direct"
    ].includes(proxy.type)) {
      throw new Error(
        `Clash does not support proxy with type: ${proxy.type}`
      );
    }
    if (["vmess", "vless"].includes(proxy.type) && proxy.servername) {
      proxy.sni = proxy.servername;
      delete proxy.servername;
    }
    if (proxy["server-cert-fingerprint"]) {
      proxy["tls-fingerprint"] = proxy["server-cert-fingerprint"];
    }
    if (proxy.fingerprint) {
      proxy["tls-fingerprint"] = proxy.fingerprint;
    }
    if (proxy["dialer-proxy"]) {
      proxy["underlying-proxy"] = proxy["dialer-proxy"];
    }
    if (proxy["benchmark-url"]) {
      proxy["test-url"] = proxy["benchmark-url"];
    }
    if (proxy["benchmark-timeout"]) {
      proxy["test-timeout"] = proxy["benchmark-timeout"];
    }
    if (proxy.type === "vmess") {
      proxy.cipher = normalizeVmessSecurity(proxy.cipher);
    }
    if (["vless", "vmess"].includes(proxy.type) && proxy.network === "xhttp") {
      proxy._mihomo_xhttp = true;
      if (isPlainObject(proxy["xhttp-opts"]?.["download-settings"])) {
        proxy._mihomo_xhttp_download = true;
      }
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function QX_SS() {
  const name = "QX SS Parser";
  const test = (line) => {
    return /^shadowsocks\s*=/.test(line.split(",")[0].trim()) && line.indexOf("ssr-protocol") === -1;
  };
  const parse2 = (line) => {
    const parser5 = getParser3();
    return parser5.parse(line);
  };
  return { name, test, parse: parse2 };
}
function QX_SSR() {
  const name = "QX SSR Parser";
  const test = (line) => {
    return /^shadowsocks\s*=/.test(line.split(",")[0].trim()) && line.indexOf("ssr-protocol") !== -1;
  };
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_VMess() {
  const name = "QX VMess Parser";
  const test = (line) => {
    return /^vmess\s*=/.test(line.split(",")[0].trim());
  };
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_VLESS() {
  const name = "QX VLESS Parser";
  const test = (line) => {
    return /^vless\s*=/.test(line.split(",")[0].trim());
  };
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_AnyTLS() {
  const name = "QX AnyTLS Parser";
  const test = (line) => {
    return /^anytls\s*=/.test(line.split(",")[0].trim());
  };
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_Mieru() {
  const name = "QX Mieru Parser";
  const test = (line) => /^mieru\s*=/.test(line);
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_Hysteria2() {
  const name = "QX Hysteria2 Parser";
  const test = (line) => /^hysteria2\s*=/.test(line);
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_Trojan() {
  const name = "QX Trojan Parser";
  const test = (line) => {
    return /^trojan\s*=/.test(line.split(",")[0].trim());
  };
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_Http() {
  const name = "QX HTTP Parser";
  const test = (line) => {
    return /^http\s*=/.test(line.split(",")[0].trim());
  };
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function QX_Socks5() {
  const name = "QX Socks5 Parser";
  const test = (line) => {
    return /^socks5\s*=/.test(line.split(",")[0].trim());
  };
  const parse2 = (line) => getParser3().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_SS() {
  const name = "Loon SS Parser";
  const test = (line) => {
    return line.split(",")[0].split("=")[1].trim().toLowerCase() === "shadowsocks";
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_SSR() {
  const name = "Loon SSR Parser";
  const test = (line) => {
    return line.split(",")[0].split("=")[1].trim().toLowerCase() === "shadowsocksr";
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
var LOON_VMESS = /^[^=,]*=\s*vmess\s*,[^,]*,[^,]*,[^,]*,\s*"/i;
function Loon_VMess() {
  const name = "Loon VMess Parser";
  const test = (line) => LOON_VMESS.test(line);
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_Vless() {
  const name = "Loon Vless Parser";
  const test = (line) => {
    return /^.*=\s*vless/i.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_Trojan() {
  const name = "Loon Trojan Parser";
  const test = (line) => {
    return /^.*=\s*trojan/i.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_AnyTLS() {
  const name = "Loon AnyTLS Parser";
  const test = (line) => {
    return /^.*=\s*anytls/i.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_Hysteria2() {
  const name = "Loon Hysteria2 Parser";
  const test = (line) => {
    return /^.*=\s*Hysteria2/i.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_Http() {
  const name = "Loon HTTP Parser";
  const test = (line) => {
    return /^.*=\s*http/i.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_Socks5() {
  const name = "Loon SOCKS5 Parser";
  const test = (line) => {
    return /^.*=\s*socks5/i.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_Tailscale() {
  const name = "Loon Tailscale Parser";
  const test = (line) => /^[^=,]*=\s*tailscale\s*(?:,|$)/i.test(line);
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_Mieru() {
  const name = "Loon Mieru Parser";
  const test = (line) => /^[^=,]*=\s*mieru\s*,/i.test(line);
  const parse2 = (line) => getParser2().parse(line);
  return { name, test, parse: parse2 };
}
function Loon_WireGuard() {
  const name = "Loon WireGuard Parser";
  const test = (line) => {
    return /^.*=\s*wireguard/i.test(line.split(",")[0]);
  };
  const parse2 = (line) => {
    const name2 = line.match(
      /(^.*?)\s*?=\s*?wireguard\s*?,.+?\s*?=\s*?.+?/i
    )?.[1];
    line = line.replace(name2, "").replace(/^\s*?=\s*?wireguard\s*/i, "");
    let peers = line.match(
      /,\s*?peers\s*?=\s*?\[\s*?\{\s*?(.+?)\s*?\}\s*?\]/i
    )?.[1];
    let serverPort = peers.match(
      /(,|^)\s*?endpoint\s*?=\s*?"?(.+?):(\d+)"?\s*?(,|$)/i
    );
    let server = serverPort?.[2];
    let port = parseInt(serverPort?.[3], 10);
    let mtu = line.match(/(,|^)\s*?mtu\s*?=\s*?"?(\d+?)"?\s*?(,|$)/i)?.[2];
    if (mtu) {
      mtu = parseInt(mtu, 10);
    }
    let keepalive = line.match(
      /(,|^)\s*?keepalive\s*?=\s*?"?(\d+?)"?\s*?(,|$)/i
    )?.[2];
    if (keepalive) {
      keepalive = parseInt(keepalive, 10);
    }
    let reserved = peers.match(
      /(,|^)\s*?reserved\s*?=\s*?"?(\[\s*?.+?\s*?\])"?\s*?(,|$)/i
    )?.[2];
    if (reserved) {
      reserved = JSON.parse(reserved);
    }
    let dns;
    const serverDns = line.match(
      /(?:^|,)\s*server-dns\s*=\s*(?:"([^"]*)"|([^"]*?))(?=\s*(?:,\s*[\w-]+\s*=|$))/i
    );
    let dnsv4 = line.match(/(,|^)\s*?dns\s*?=\s*?"?(.+?)"?\s*?(,|$)/i)?.[2];
    let dnsv6 = line.match(
      /(,|^)\s*?dnsv6\s*?=\s*?"?(.+?)"?\s*?(,|$)/i
    )?.[2];
    if (dnsv4 || dnsv6) {
      dns = [];
      if (dnsv4) {
        dns.push(dnsv4);
      }
      if (dnsv6) {
        dns.push(dnsv6);
      }
    }
    let allowedIps = peers.match(/(,|^)\s*?allowed-ips\s*?=\s*?"(.+?)"\s*?(,|$)/i)?.[2]?.split(",").map((i) => i.trim());
    let preSharedKey = peers.match(
      /(,|^)\s*?preshared-key\s*?=\s*?"?(.+?)"?\s*?(,|$)/i
    )?.[2];
    let ip = line.match(
      /(,|^)\s*?interface-ip\s*?=\s*?"?(.+?)"?\s*?(,|$)/i
    )?.[2];
    let ipv6 = line.match(
      /(,|^)\s*?interface-ipv6\s*?=\s*?"?(.+?)"?\s*?(,|$)/i
    )?.[2];
    let publicKey = peers.match(
      /(,|^)\s*?public-key\s*?=\s*?"?(.+?)"?\s*?(,|$)/i
    )?.[2];
    const proxy = {
      type: "wireguard",
      name: name2,
      server,
      port,
      ip,
      ipv6,
      "private-key": line.match(
        /(,|^)\s*?private-key\s*?=\s*?"?(.+?)"?\s*?(,|$)/i
      )?.[2],
      "public-key": publicKey,
      mtu,
      keepalive,
      reserved,
      "allowed-ips": allowedIps,
      "preshared-key": preSharedKey,
      dns,
      "server-dns": (serverDns?.[1] ?? serverDns?.[2])?.split(",").map((item) => item.trim()).filter(Boolean),
      udp: true,
      peers: [
        {
          server,
          port,
          ip,
          ipv6,
          "public-key": publicKey,
          "pre-shared-key": preSharedKey,
          "allowed-ips": allowedIps,
          reserved
        }
      ]
    };
    const fields = line.replace(peers, "").match(/(?:[^",]+|"[^"]*")+/g);
    for (const field of fields) {
      const option = field.match(
        /^\s*(interface|allow-other-interface)\s*=\s*(.*)$/i
      );
      if (!option) continue;
      const [, key, raw] = option;
      const value = raw.trim().replace(/^"(.*)"$/, "$1");
      setLoonInterfaceOption(proxy, key.toLowerCase(), value);
    }
    if (Array.isArray(proxy.dns) && proxy.dns.length > 0) {
      proxy["remote-dns-resolve"] = true;
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function Surge_Direct() {
  const name = "Surge Direct Parser";
  const test = (line) => /^[^=,]*=\s*direct\s*$/i.test(line.split(",")[0]);
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_AnyTLS() {
  const name = "Surge AnyTLS Parser";
  const test = (line) => {
    return /^.*=\s*anytls/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_TrustTunnel() {
  const name = "Surge TrustTunnel Parser";
  const test = (line) => {
    return /^.*=\s*trust-tunnel/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_Masque() {
  const name = "Surge MASQUE Parser";
  const test = (line) => {
    return /^.*=\s*masque/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_H2Connect() {
  const name = "Surge HTTP/2 CONNECT Parser";
  const test = (line) => {
    return /^.*=\s*h2-connect/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_SSH() {
  const name = "Surge SSH Parser";
  const test = (line) => {
    return /^.*=\s*ssh/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_SS() {
  const name = "Surge SS Parser";
  const test = (line) => {
    return /^.*=\s*ss/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_VMess() {
  const name = "Surge VMess Parser";
  const test = (line) => {
    return /^.*=\s*vmess/.test(line.split(",")[0]) && line.indexOf("username") !== -1 && !LOON_VMESS.test(line);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_VLESS() {
  const name = "Surge VLESS Parser";
  const test = (line) => /^.*=\s*vless\s*$/.test(line.split(",")[0]) && /,\s*username\s*=/.test(line);
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_Trojan() {
  const name = "Surge Trojan Parser";
  const test = (line) => {
    return /^.*=\s*trojan/.test(line.split(",")[0]) && !/^[^=,]*=\s*trojan\s*,[^,]*,[^,]*,\s*"/.test(line);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
var LOON_ONLY_OPTIONS = /(^|,)\s*(fast-open|over-tls|tls-name|ip-mode|tls-cert-sha256|tls-pubkey-sha256|server-dns)\s*=/i;
function Surge_Http() {
  const name = "Surge HTTP Parser";
  const test = (line) => {
    return /^.*=\s*https?/.test(line.split(",")[0]) && !LOON_ONLY_OPTIONS.test(line);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_Socks5() {
  const name = "Surge Socks5 Parser";
  const test = (line) => {
    return /^.*=\s*socks5(-tls)?/.test(line.split(",")[0]) && !LOON_ONLY_OPTIONS.test(line);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_External() {
  const name = "Surge External Parser";
  const test = (line) => {
    return /^.*=\s*external/.test(line.split(",")[0]);
  };
  const parse2 = (line) => {
    const proxy = getParser().parse(line);
    proxy.addresses = proxy.addresses.map((ip) => ip.trim().replace(/^\[/, "").replace(/\]$/, "")).filter(isIP);
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function Snell() {
  const name = "Snell Parser";
  const test = (line) => /^[^=,]*=\s*(?:snell|opensnell)\s*,/i.test(line);
  const parse2 = (line) => {
    const fields = line.match(/(?:[^",]+|"(?:\\.|[^"\\])*")+/g).slice(3);
    const loonOption = /^(?:(?:udp|obfs-name|ip-mode|server-dns)\s*=|block-quic\s*=\s*(?:true|false)$)/;
    const isLoon = fields[0]?.trim().startsWith('"') || fields.some((field) => loonOption.test(field.trim()));
    const proxy = (isLoon ? getParser2() : getParser()).parse(line);
    if (proxy.mode && !SNELL_V6_MODES.includes(proxy.mode)) {
      if (proxy.version === 6) {
        app_default.error(`Unsupported Snell v6 mode for proxy ${proxy.name}`);
        return [];
      }
      delete proxy.mode;
    }
    return proxy;
  };
  return { name, test, parse: parse2 };
}
function Surge_Tuic() {
  const name = "Surge Tuic Parser";
  const test = (line) => {
    return /^.*=\s*tuic(-v5)?/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_WireGuard() {
  const name = "Surge WireGuard Parser";
  const test = (line) => {
    return /^.*=\s*wireguard/.test(line.split(",")[0]);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function Surge_Hysteria2() {
  const name = "Surge Hysteria2 Parser";
  const test = (line) => {
    return /^.*=\s*hysteria2/.test(line.split(",")[0]) && !/^[^=,]*=\s*hysteria2\s*,[^,]*,[^,]*,\s*"/.test(line);
  };
  const parse2 = (line) => getParser().parse(line);
  return { name, test, parse: parse2 };
}
function isIP(ip) {
  return isIPv4(ip) || isIPv6(ip);
}
var parsers_default = [
  URI_PROXY(),
  URI_Naive(),
  URI_SOCKS(),
  URI_SS(),
  URI_SSR(),
  URI_VMess(),
  URI_VLESS(),
  URI_TUIC(),
  URI_WireGuard(),
  URI_Hysteria(),
  URI_Hysteria2(),
  URI_Trojan(),
  URI_AnyTLS(),
  URI_Mieru(),
  Clash_All(),
  Surge_Direct(),
  Surge_AnyTLS(),
  Surge_TrustTunnel(),
  Surge_Masque(),
  Surge_H2Connect(),
  Surge_SSH(),
  Surge_SS(),
  Surge_VMess(),
  Surge_VLESS(),
  Surge_Trojan(),
  Surge_Http(),
  Snell(),
  Surge_Tuic(),
  Surge_WireGuard(),
  Surge_Hysteria2(),
  Surge_Socks5(),
  Surge_External(),
  Loon_SS(),
  Loon_SSR(),
  Loon_VMess(),
  Loon_Vless(),
  Loon_Hysteria2(),
  Loon_Trojan(),
  Loon_AnyTLS(),
  Loon_Http(),
  Loon_Socks5(),
  Loon_WireGuard(),
  Loon_Tailscale(),
  Loon_Mieru(),
  QX_SS(),
  QX_SSR(),
  QX_VMess(),
  QX_VLESS(),
  QX_AnyTLS(),
  QX_Mieru(),
  QX_Hysteria2(),
  QX_Trojan(),
  QX_Http(),
  QX_Socks5()
];

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/surge.js
import _5 from "lodash";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/utils.js
import _4 from "lodash";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/preprocessors/index.js
import { Base64 as Base642 } from "js-base64";
import { isAlias, isScalar, isSeq, parseDocument, visit } from "yaml";
var CLASH_YAML_PARSE_OPTIONS = { merge: true, logLevel: "error" };
function mayContainShortIds(raw) {
  return typeof raw === "string" && raw.includes("short-id");
}
function normalizeClashYaml(raw) {
  if (!mayContainShortIds(raw)) return raw;
  try {
    const document = parseDocument(raw, CLASH_YAML_PARSE_OPTIONS);
    return normalizeClashYamlDocument(raw, document);
  } catch (e) {
    return raw;
  }
}
function normalizeClashYamlDocument(raw, document, content) {
  const anchors = /* @__PURE__ */ new Map();
  const aliases = /* @__PURE__ */ new Map();
  visit(document, {
    Node(_8, node) {
      if (isAlias(node)) {
        aliases.set(node.range[0], anchors.get(node.source));
      } else if (node.anchor) {
        anchors.set(node.anchor, node);
      }
    }
  });
  const resolveAlias = (node) => isAlias(node) ? aliases.get(node.range[0]) : node;
  const needsQuotes = (node) => isScalar(node) && typeof node.value !== "string" && node.value !== null && !node.tag && node.source;
  const realityConfigs = /* @__PURE__ */ new Set();
  visit(document, {
    Pair(_8, { key, value }) {
      const name = resolveAlias(key)?.value;
      if (["reality-opts", "reality-config"].includes(name)) {
        realityConfigs.add(value);
      }
    }
  });
  const shortIds = /* @__PURE__ */ new Set();
  for (const config of realityConfigs) {
    visit(config, {
      Alias(_8, alias) {
        realityConfigs.add(resolveAlias(alias));
      },
      Pair(_8, { key, value }) {
        if (resolveAlias(key)?.value === "short-id") {
          shortIds.add(value);
        }
      }
    });
  }
  const replacements = /* @__PURE__ */ new Map();
  for (const value of shortIds) {
    const node = resolveAlias(value);
    if (isSeq(node)) {
      for (const item of node.items) shortIds.add(item);
    } else if (needsQuotes(node)) {
      replacements.set(node, JSON.stringify(node.source));
    }
  }
  if (replacements.size === 0) return raw;
  if (content === void 0) {
    content = document.errors.length > 0 ? safeLoad(raw) : document.toJS();
  }
  if (![content?.proxies, content?.listeners].some(
    (items) => Array.isArray(items) && items.length > 0
  ))
    return raw;
  const chunks = [];
  let offset = 0;
  for (const [node, content2] of [...replacements].sort(
    ([left], [right]) => left.range[0] - right.range[0]
  )) {
    chunks.push(raw.slice(offset, node.range[0]), content2);
    offset = node.range[1];
  }
  return chunks.join("") + raw.slice(offset);
}
function HTML() {
  const name = "HTML";
  const test = (raw) => /^<!DOCTYPE html>/.test(raw);
  const parse2 = () => "";
  return { name, test, parse: parse2 };
}
var SUBSCRIPTION_LINE = /^(?:[\w+]+:\/\/\S|\w+\s*=\s*\w)/m;
function Base64Encoded() {
  const name = "Base64 Pre-processor";
  const keys = [
    "dm1lc3M",
    // vmess
    "c3NyOi8v",
    // ssr://
    "c29ja3M6Ly",
    // socks://
    "dHJvamFu",
    // trojan
    "c3M6Ly",
    // ss:/
    "c3NkOi8v",
    // ssd://
    "c2hhZG93",
    // shadow
    "aHR0c",
    // htt
    "dmxlc3M=",
    // vless
    "aHlzdGVyaWEy",
    // hysteria2
    "aHkyOi8v",
    // hy2://
    "d2lyZWd1YXJkOi8v",
    // wireguard://
    "d2c6Ly8=",
    // wg://
    "dHVpYzovLw=="
    // tuic://
  ];
  const test = function(raw) {
    return Base642.isValid(raw) && !/^\w+:\/\/\w+/im.test(raw) && keys.some((k) => raw.indexOf(k) !== -1);
  };
  const parse2 = function(raw) {
    const decoded = Base642.decode(raw);
    if (!SUBSCRIPTION_LINE.test(decoded)) {
      app_default.error(
        `Base64 Pre-processor error: decoded line does not start with protocol`
      );
      return raw;
    }
    return decoded;
  };
  return { name, test, parse: parse2 };
}
function fallbackBase64Encoded() {
  const name = "Fallback Base64 Pre-processor";
  const test = function(raw) {
    return Base642.isValid(raw);
  };
  const parse2 = function(raw) {
    const decoded = Base642.decode(raw);
    if (!SUBSCRIPTION_LINE.test(decoded)) {
      app_default.error(
        `Fallback Base64 Pre-processor error: decoded line does not start with protocol`
      );
      return raw;
    }
    return decoded;
  };
  return { name, test, parse: parse2 };
}
function Clash() {
  const name = "Clash Pre-processor";
  const prepare = function(raw, detect) {
    if (detect && !/proxies/.test(raw)) return false;
    let document;
    let content;
    if (mayContainShortIds(raw)) {
      try {
        document = parseDocument(raw, CLASH_YAML_PARSE_OPTIONS);
        if (document.errors.length === 0) content = document.toJS();
      } catch (e) {
        document = void 0;
      }
    }
    if (content === void 0) content = safeLoad(raw);
    if (detect && !Array.isArray(content.proxies) && !Array.isArray(content["proxy-groups"]))
      return false;
    if (document) {
      const normalized = normalizeClashYamlDocument(
        raw,
        document,
        content
      );
      if (normalized !== raw) return { normalized };
    }
    return { content };
  };
  const test = (raw) => prepare(raw, true);
  const parse2 = function(raw, includeProxies, match = prepare(raw)) {
    const { proxies } = match.normalized === void 0 ? match.content : safeLoad(match.normalized);
    return (includeProxies ? "proxies:\n" : "") + (Array.isArray(proxies) ? proxies : []).map((p) => {
      return `${includeProxies ? "  - " : ""}${JSON.stringify(
        p
      )}
`;
    }).join("");
  };
  return { name, test, parse: parse2 };
}
function SSD() {
  const name = "SSD Pre-processor";
  const test = function(raw) {
    return raw.indexOf("ssd://") === 0;
  };
  const parse2 = function(raw) {
    const output = [];
    let ssdinfo = JSON.parse(Base642.decode(raw.split("ssd://")[1]));
    let port = ssdinfo.port;
    let method = ssdinfo.encryption;
    let password = ssdinfo.password;
    let servers = ssdinfo.servers;
    for (let i = 0; i < servers.length; i++) {
      let server = servers[i];
      method = server.encryption ? server.encryption : method;
      password = server.password ? server.password : password;
      let userinfo = Base642.encode(method + ":" + password);
      let hostname = server.server;
      port = server.port ? server.port : port;
      let tag = server.remarks ? server.remarks : i;
      let plugin = server.plugin_options ? "/?plugin=" + encodeURIComponent(
        server.plugin + ";" + server.plugin_options
      ) : "";
      output[i] = "ss://" + userinfo + "@" + hostname + ":" + port + plugin + "#" + tag;
    }
    return output.join("\n");
  };
  return { name, test, parse: parse2 };
}
function FullConfig() {
  const name = "Full Config Preprocessor";
  const test = function(raw) {
    return /^(\[server_local\]|\[Proxy\])/gm.test(raw);
  };
  const parse2 = function(raw) {
    const match = raw.match(
      /^\[server_local|Proxy\]([\s\S]+?)^\[.+?\](\r?\n|$)/im
    )?.[1];
    return match || raw;
  };
  return { name, test, parse: parse2 };
}
var preprocessors_default = [
  HTML(),
  Clash(),
  Base64Encoded(),
  SSD(),
  FullConfig(),
  fallbackBase64Encoded()
];

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/utils.js
var Result = class {
  constructor(proxy) {
    this.proxy = proxy;
    this.output = [];
  }
  append(data) {
    if (typeof data === "undefined") {
      throw new Error("required field is missing");
    }
    this.output.push(data);
  }
  appendIfPresent(data, attr) {
    if (isPresent2(this.proxy, attr)) {
      this.append(data);
    }
  }
  toString() {
    return this.output.join("");
  }
};
function isPresent2(obj, attr) {
  const data = _4.get(obj, attr);
  return typeof data !== "undefined" && data !== null;
}
function parseUdpFlag(value) {
  if (value == null) return;
  if (typeof value === "string") value = value.trim().toLowerCase();
  return [true, 1, "1", "true", "on"].includes(value);
}
function getUdpOverTcpOptions(proxy) {
  const version = proxy["udp-over-tcp-version"];
  return {
    udp: parseUdpFlag(proxy.udp),
    uot: parseUdpFlag(proxy["udp-over-tcp"] ?? proxy.uot),
    version: typeof version === "string" && /^\d+$/.test(version.trim()) ? Number(version) : version
  };
}
function quoteProxyValue(value) {
  return `"${String(value).replace(/["\\]/g, "\\$&")}"`;
}
function quoteSnellPsk(value) {
  const psk = String(value);
  return psk.includes('"') || psk.endsWith("\\") ? quoteProxyValue(psk) : `"${psk}"`;
}
function supportsVlessTransportSecurity(proxy) {
  const { network, flow, encryption } = proxy;
  const reality = proxy["reality-opts"];
  const secure = Boolean(proxy.tls || reality);
  if (network === "ws" && reality) return false;
  if (network === "grpc") return secure && !flow;
  if (!flow) return true;
  const encrypted = isNotBlank(encryption) && encryption.trim() !== "none";
  return encrypted || secure && !["ws", "xhttp"].includes(network);
}
function isTrojanGrpcH2c(proxy) {
  return proxy.type === "trojan" && proxy.network === "grpc" && proxy.tls === false && !proxy["reality-opts"];
}
function supportsTrustTunnelClientRandomOptions(proxy, targetPlatform6) {
  if (proxy.type !== "trusttunnel" || ["surge", "surgemac", "json"].includes(targetPlatform6.toLowerCase())) {
    return true;
  }
  const field = ["client-random-auth-key", "client-random-prefix"].find(
    (key) => isPresent2(proxy, key)
  );
  if (!field) return true;
  app_default.error(
    `Target platform ${targetPlatform6} does not support ${field} for TrustTunnel proxy ${proxy.name || `${proxy.server}:${proxy.port}`}. Proxy has been filtered.`
  );
  return false;
}
function isShadowsocksOverTls(proxy) {
  const normalizedNetwork = typeof proxy?.network === "string" ? proxy.network.trim().toLowerCase() : proxy?.network;
  return proxy?.type === "ss" && proxy?.tls === true && !isPresent2(proxy, "plugin") && (!isPresent2(proxy, "network") || normalizedNetwork === "tcp");
}
function normalizePluginMuxValue(mux) {
  if (typeof mux === "boolean") return Number(mux);
  if (typeof mux === "string") {
    const normalized = mux.trim().toLowerCase();
    if (normalized === "true") return 1;
    if (normalized === "false") return 0;
    if (/^\d+$/.test(normalized)) return parseInt(normalized, 10);
  }
  return mux;
}
function normalizePluginMuxBooleanValue(mux) {
  return Boolean(normalizePluginMuxValue(mux));
}
function supportsShadowsocksV2rayPluginMode(proxy, supportedModes) {
  if (proxy?.type !== "ss" || proxy?.plugin !== "v2ray-plugin") return true;
  const normalizedMode = typeof proxy?.["plugin-opts"]?.mode === "string" ? proxy["plugin-opts"].mode.trim().toLowerCase() : proxy?.["plugin-opts"]?.mode;
  return supportedModes.includes(normalizedMode);
}
function restoreShadowTLSOpts(target, serverNameKey) {
  if (target?.plugin !== "shadow-tls" || !target["plugin-opts"]) {
    return void 0;
  }
  const opts = target["plugin-opts"];
  const enabled = Boolean(opts.password) || opts.version != null && Number(opts.version) !== 0;
  target["shadow-tls-opts"] = {
    password: opts.password,
    version: opts.version
  };
  if (opts.host != null) target[serverNameKey] = opts.host;
  if (opts.alpn != null) target.alpn = opts.alpn;
  delete target.plugin;
  delete target["plugin-opts"];
  return enabled;
}
function restoreShadowTLSProxyOpts(proxy) {
  if (["vmess", "vless", "trojan", "anytls"].includes(proxy.type)) {
    const restored = restoreShadowTLSOpts(proxy, "sni");
    if (restored && ["vmess", "vless"].includes(proxy.type)) {
      proxy.tls = true;
    }
  }
  if (proxy.type === "vless" && proxy.network === "xhttp") {
    const downloadSettings = proxy["xhttp-opts"]?.["download-settings"];
    if (restoreShadowTLSOpts(downloadSettings, "servername")) {
      downloadSettings.tls = true;
    }
  }
}
function parseWireGuardCIDR(cidr, max) {
  if (cidr == null) return void 0;
  const normalized = `${cidr}`.trim();
  if (!/^\d+$/.test(normalized)) return void 0;
  const parsed = parseInt(normalized, 10);
  if (parsed < 0 || parsed > max) return void 0;
  return parsed;
}
function parseWireGuardInterfaceAddress(value, family) {
  if (value == null) return null;
  const raw = `${value}`.trim();
  if (!raw) return null;
  const [, hostRaw = raw, cidrRaw] = /^(.*?)(?:\/(\d+))?$/.exec(raw) || [];
  const host = `${hostRaw}`.trim().replace(/^\[/, "").replace(/\]$/, "");
  const isIPv4Family = family === "ipv4";
  const isValid = isIPv4Family ? isIPv4(host) : isIPv6(host);
  if (!isValid) return null;
  const max = isIPv4Family ? 32 : 128;
  return {
    address: host,
    cidr: parseWireGuardCIDR(cidrRaw, max)
  };
}
function normalizeWireGuardInterfaceAddress(proxy, config) {
  const { addressKey, cidrKey, family, defaultCIDR } = config;
  const parsed = parseWireGuardInterfaceAddress(proxy[addressKey], family);
  if (!parsed) {
    if (proxy[addressKey] == null || `${proxy[addressKey]}`.trim().length === 0) {
      delete proxy[cidrKey];
    }
    return;
  }
  proxy[addressKey] = parsed.address;
  const normalizedCIDR = parseWireGuardCIDR(proxy[cidrKey], defaultCIDR);
  proxy[cidrKey] = normalizedCIDR ?? parsed.cidr ?? defaultCIDR;
}
function normalizeWireGuardInterface(proxy = {}) {
  normalizeWireGuardInterfaceAddress(proxy, {
    addressKey: "ip",
    cidrKey: "ip-cidr",
    family: "ipv4",
    defaultCIDR: 32
  });
  normalizeWireGuardInterfaceAddress(proxy, {
    addressKey: "ipv6",
    cidrKey: "ipv6-cidr",
    family: "ipv6",
    defaultCIDR: 128
  });
  return proxy;
}
function getWireGuardAddressWithCIDR(proxy = {}, family = "ipv4") {
  const config = family === "ipv6" ? { addressKey: "ipv6", cidrKey: "ipv6-cidr", defaultCIDR: 128 } : { addressKey: "ip", cidrKey: "ip-cidr", defaultCIDR: 32 };
  const parsed = parseWireGuardInterfaceAddress(
    proxy[config.addressKey],
    family
  );
  if (!parsed) return void 0;
  const normalizedCIDR = parseWireGuardCIDR(
    proxy[config.cidrKey],
    config.defaultCIDR
  );
  return `${parsed.address}/${normalizedCIDR ?? parsed.cidr ?? config.defaultCIDR}`;
}
function produceProxyListOutput(list, type, opts = {}, { preserveEcn = false } = {}) {
  if (!preserveEcn) {
    list = list.map((proxy) => {
      if (!Object.hasOwn(proxy, "ecn")) return proxy;
      const config = { ...proxy };
      delete config.ecn;
      return config;
    });
  }
  if (type === "internal") return list;
  if (opts.prettyYaml || opts["pretty-yaml"]) {
    return normalizeClashYaml(
      yaml_default.safeDump(
        {
          proxies: list
        },
        {
          lineWidth: -1
        }
      )
    );
  }
  return "proxies:\n" + list.map((proxy) => "  - " + JSON.stringify(proxy) + "\n").join("");
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/surge.js
var targetPlatform = "Surge";
var SurgeUnsupportedProxyError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "SurgeUnsupportedProxyError";
  }
};
function unsupported(message) {
  return new SurgeUnsupportedProxyError(message);
}
var ipVersions = {
  dual: "dual",
  ipv4: "v4-only",
  ipv6: "v6-only",
  "ipv4-prefer": "prefer-v4",
  "ipv6-prefer": "prefer-v6"
};
function stripSurgeQuotes(value) {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  const quote = trimmed[0];
  if ((quote === '"' || quote === "'") && trimmed[trimmed.length - 1] === quote) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}
function quoteSurgeValue(value) {
  const text = String(stripSurgeQuotes(value));
  return `"${text}"`;
}
function hasNonBlankValue(value) {
  return value != null && `${value}`.trim().length > 0;
}
function appendSurgePolicyParameters(result, proxy) {
  const isDirect = proxy.type === "direct";
  const supportsInterface = !["wireguard", "wireguard-surge"].includes(
    proxy.type
  );
  const ipVersion = proxy["ip-version"];
  const tos = stripSurgeQuotes(proxy.tos);
  if (tos != null && (!/^(?:\d+|0x[\da-f]+)$/i.test(tos) || Number(tos) > 255)) {
    throw new Error("Surge tos must be an integer between 0 and 255");
  }
  const parameters = {
    "ip-version": ipVersions[ipVersion] ?? ipVersion,
    "no-error-alert": isDirect ? void 0 : proxy["no-error-alert"],
    tfo: proxy.tfo ?? proxy["fast-open"],
    "test-url": proxy["test-url"],
    "test-timeout": proxy["test-timeout"],
    "test-udp": proxy["test-udp"],
    hybrid: proxy.hybrid,
    tos,
    "allow-other-interface": supportsInterface ? proxy["allow-other-interface"] : void 0,
    interface: supportsInterface ? proxy.interface ?? proxy["interface-name"] : void 0,
    "dns-follow-interface": supportsInterface ? proxy["dns-follow-interface"] : void 0,
    "block-quic": proxy["block-quic"],
    ecn: isDirect ? void 0 : proxy.ecn,
    "underlying-proxy": isDirect ? void 0 : proxy["underlying-proxy"]
  };
  for (const [key, value] of Object.entries(parameters)) {
    if (value == null) continue;
    if (proxy.type === "snell" && key === "underlying-proxy" && /[,"'\\]/.test(value)) {
      result.append(`,${key}=${quoteProxyValue(value)}`);
      continue;
    }
    const formatted = typeof value === "string" && value.includes(",") ? quoteSurgeValue(value) : value;
    result.append(`,${key}=${formatted}`);
  }
}
function appendPortHopping(result, proxy) {
  if (hasNonBlankValue(proxy.ports)) {
    if (hasNonBlankValue(stripSurgeQuotes(proxy["underlying-proxy"]))) {
      throw new Error(
        "Surge port-hopping cannot be combined with underlying-proxy"
      );
    }
    result.append(
      `,port-hopping="${String(proxy.ports).replace(/,/g, ";")}"`
    );
  }
  if (hasNonBlankValue(proxy["hop-interval"])) {
    result.append(`,port-hopping-interval=${proxy["hop-interval"]}`);
  }
}
function formatSurgeAlpn(alpn) {
  const values = Array.isArray(alpn) ? alpn : stripSurgeQuotes(`${alpn || ""}`).split(",");
  return values.filter((item) => item != null).map((item) => String(stripSurgeQuotes(item)).trim()).filter((item) => item !== "").join(",");
}
function appendAlpn(result, proxy) {
  const alpn = formatSurgeAlpn(proxy.alpn);
  if (alpn) result.append(`,alpn="${alpn}"`);
}
function appendClientFingerprint(result, proxy) {
  if (proxy.network === "h3" || ["tuic", "hysteria2", "masque-surge"].includes(proxy.type)) {
    return;
  }
  const value = proxy._surge_client_fingerprint ?? proxy["client-fingerprint"];
  if (typeof value !== "string") return;
  let fingerprint = value.trim().toLowerCase();
  if (!["auto", "none", "apple-26", "chromium-155"].includes(fingerprint)) {
    const family = fingerprint.replace(/^hello/, "").split(/[-_]/, 1)[0].replace(/([a-z])\d+$/, "$1");
    if (["chrome", "edge", "android", "360", "qq"].includes(family)) {
      fingerprint = "chromium-155";
    } else if (["safari", "ios"].includes(family)) {
      fingerprint = "apple-26";
    } else if ([
      "firefox",
      "golang",
      "random",
      "randomized",
      "randomizedalpn",
      "randomizednoalpn"
    ].includes(family)) {
      fingerprint = "auto";
    } else {
      return;
    }
  }
  result.append(`,client-fingerprint=${fingerprint}`);
}
function getShadowTLSAlpn(proxy) {
  return formatSurgeAlpn(proxy?.["plugin-opts"]?.alpn ?? proxy?.alpn);
}
function appendShadowTLS(result, proxy, includeUdpPort = false) {
  if (proxy.plugin !== "shadow-tls" || !proxy["plugin-opts"]) return;
  const password = proxy["plugin-opts"].password;
  const host = proxy["plugin-opts"].host;
  const version = proxy["plugin-opts"].version;
  if (!password) return;
  result.append(`,shadow-tls-password="${password}"`);
  if (host) result.append(`,shadow-tls-sni=${host}`);
  if (version) {
    if (version < 2) {
      throw unsupported(`shadow-tls version ${version} is not supported`);
    }
    result.append(`,shadow-tls-version=${version}`);
  }
  const alpn = getShadowTLSAlpn(proxy);
  if (alpn) result.append(`,alpn="${alpn}"`);
  if (includeUdpPort) {
    result.appendIfPresent(`,udp-port=${proxy["udp-port"]}`, "udp-port");
  }
}
function appendTlsProxyParams(result, proxy, enabled = true) {
  if (!enabled) {
    return;
  }
  const fingerprint = proxy["tls-fingerprint"];
  if (hasNonBlankValue(fingerprint)) {
    result.append(`,server-cert-fingerprint-sha256=${fingerprint}`);
  }
  result.appendIfPresent(`,sni="${proxy.sni}"`, "sni");
  result.appendIfPresent(
    `,server-cert-verify-name=${quoteSurgeValue(
      proxy["name-cert-verify"]
    )}`,
    "name-cert-verify"
  );
  if (proxy.plugin !== "shadow-tls") {
    appendAlpn(result, proxy);
  }
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  const clientCert = isPresent2(proxy, "keystore-client-cert") ? proxy["keystore-client-cert"] : proxy["client-cert"];
  if (isPresent2(proxy, "keystore-client-cert") || isPresent2(proxy, "client-cert")) {
    result.append(`,client-cert=${quoteSurgeValue(clientCert)}`);
  }
  appendClientFingerprint(result, proxy);
  const echOpts = isPlainObject(proxy["ech-opts"]) ? proxy["ech-opts"] : void 0;
  const echEnabled = echOpts ? isMihomoEchEnabled(echOpts.enable) : isNotBlank(proxy._echConfigList);
  if (echEnabled && !proxy["reality-opts"]) {
    const config = normalizeInlineEchConfigList(
      echOpts ? echOpts.config : proxy._echConfigList
    );
    if (!config) {
      throw unsupported(
        "Surge ECH requires an inline ECHConfigList in base64 or base64url"
      );
    }
    result.append(`,ech-config=${config}`);
  }
}
function appendSshPrivateKey(result, proxy) {
  const privateKey = isPresent2(proxy, "keystore-private-key") ? proxy["keystore-private-key"] : proxy["private-key"];
  if (isPresent2(proxy, "keystore-private-key") || isPresent2(proxy, "private-key")) {
    result.append(`,private-key=${quoteSurgeValue(privateKey)}`);
  }
}
function warnMaxStreamsIfNeeded(proxy) {
  if (!isPresent2(proxy, "max-streams")) return;
  const maxStreams = Number(stripSurgeQuotes(proxy["max-streams"]));
  if (!Number.isInteger(maxStreams) || maxStreams <= 3) return;
  app_default.warn(
    `Surge ${proxy.type} proxy ${proxy.name}: max-streams=${maxStreams} is greater than 3. Too many streams sharing one TCP connection may hurt performance.`
  );
}
function hasSnellObfs(proxy) {
  return isPresent2(proxy, "obfs-opts.mode") || isPresent2(proxy, "obfs-opts.host") || isPresent2(proxy, "obfs-opts.path");
}
function isUnsupportedSnellV6Obfs(proxy) {
  return Number(proxy.version) === 6 && hasSnellObfs(proxy);
}
function Surge_Producer() {
  const produce2 = (proxy, type, opts = {}) => {
    if (proxy.network === "ws" && proxy["ws-opts"]?.["v2ray-http-upgrade"] && !["vmess", "trojan", "vless"].includes(proxy.type)) {
      throw unsupported(
        `Platform ${targetPlatform} does not support network ${proxy.network} with http upgrade`
      );
    }
    if (proxy.ports) {
      proxy.ports = String(proxy.ports);
    }
    switch (proxy.type) {
      case "ss":
        return shadowsocks(proxy);
      case "trojan":
        return trojan(proxy);
      case "vmess":
      case "vless":
        return v2ray(proxy, opts["include-unsupported-proxy"]);
      case "http":
        return http(proxy);
      case "h2-connect":
        return h2Connect(proxy);
      case "direct":
        return direct(proxy);
      case "socks5":
        return socks5(proxy);
      case "snell":
        return snell(proxy);
      case "tuic":
        return tuic(proxy);
      case "wireguard-surge":
        return wireguardPolicy(proxy);
      case "hysteria2":
        return hysteria2(proxy);
      case "ssh":
        return ssh(proxy);
      case "trusttunnel":
        return trusttunnel(proxy);
      case "masque-surge":
        return masque_surge(proxy);
    }
    if (opts["include-unsupported-proxy"] && proxy.type === "wireguard") {
      return wireguard(proxy);
    }
    if (proxy.type === "anytls") {
      if (proxy.network && (!["tcp"].includes(proxy.network) || ["tcp"].includes(proxy.network) && proxy["reality-opts"])) {
        throw unsupported(
          `Platform ${targetPlatform} does not support proxy type ${proxy.type} with network or REALITY`
        );
      }
      return anytls(proxy);
    }
    throw unsupported(
      `Platform ${targetPlatform} does not support proxy type: ${proxy.type}`
    );
  };
  return { produce: produce2 };
}
function shadowsocks(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  if (!proxy.cipher) {
    proxy.cipher = "none";
  }
  if (![
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "rc4",
    "rc4-md5",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "bf-cfb",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "cast5-cfb",
    "des-cfb",
    "idea-cfb",
    "rc2-cfb",
    "seed-cfb",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
    "none",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm"
  ].includes(proxy.cipher)) {
    throw unsupported(`cipher ${proxy.cipher} is not supported`);
  }
  result.append(`,encrypt-method=${proxy.cipher}`);
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  if (isPresent2(proxy, "plugin")) {
    if (proxy.plugin === "obfs") {
      result.append(`,obfs=${proxy["plugin-opts"].mode}`);
      result.appendIfPresent(
        `,obfs-host=${proxy["plugin-opts"].host}`,
        "plugin-opts.host"
      );
      result.appendIfPresent(
        `,obfs-uri=${proxy["plugin-opts"].path}`,
        "plugin-opts.path"
      );
    } else if (!["shadow-tls"].includes(proxy.plugin)) {
      throw unsupported(`plugin ${proxy.plugin} is not supported`);
    }
  }
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  appendShadowTLS(result, proxy, true);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function trojan(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  handleTransport(result, proxy);
  result.appendIfPresent(`,tls=${proxy.tls}`, "tls");
  appendTlsProxyParams(result, proxy);
  appendShadowTLS(result, proxy);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function anytls(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendTlsProxyParams(result, proxy);
  result.appendIfPresent(`,reuse=${proxy["reuse"]}`, "reuse");
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function trusttunnel(proxy) {
  const hasAuthKey = isPresent2(proxy, "client-random-auth-key");
  const hasPrefix = isPresent2(proxy, "client-random-prefix");
  if (hasAuthKey && hasPrefix) {
    throw new Error(
      "TrustTunnel client-random-prefix cannot be combined with client-random-auth-key"
    );
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=trust-tunnel,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username="${proxy.username}"`, "username");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  if (hasAuthKey) {
    const key = stripSurgeQuotes(proxy["client-random-auth-key"]);
    if (typeof key !== "string" || !/^[0-9a-f]+$/i.test(key)) {
      throw new Error(
        "TrustTunnel client-random-auth-key must be a hex string"
      );
    }
    const sni = stripSurgeQuotes(proxy.sni ?? proxy.server);
    if (proxy["disable-sni"] || !isNotBlank(sni) || sni.toLowerCase() === "off" || isIPv4(sni) || isIPv6(sni.replace(/^\[(.*)\]$/, "$1"))) {
      throw new Error(
        "TrustTunnel client-random-auth-key requires SNI with a hostname"
      );
    }
    result.append(`,client-random-auth-key=${key}`);
  } else if (hasPrefix) {
    const value = stripSurgeQuotes(proxy["client-random-prefix"]);
    const parts = typeof value === "string" ? value.split("/") : [];
    if (parts.length === 0 || parts.length > 2 || parts.some(
      (part) => !/^(?:[0-9a-f]{2}){1,32}$/i.test(part) || part.length !== parts[0].length
    )) {
      throw new Error(
        "TrustTunnel client-random-prefix must contain 1 to 32 hex-encoded bytes with an optional hex mask of the same length"
      );
    }
    result.append(`,client-random-prefix=${value}`);
  }
  appendHeaders(result, proxy);
  warnMaxStreamsIfNeeded(proxy);
  result.appendIfPresent(
    `,max-streams=${proxy["max-streams"]}`,
    "max-streams"
  );
  if (proxy.network === "h3") result.append(",h3=true");
  appendTlsProxyParams(result, proxy);
  result.appendIfPresent(`,reuse=${proxy["reuse"]}`, "reuse");
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function masque_surge(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=masque,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username="${proxy.username}"`, "username");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendPortHopping(result, proxy);
  appendTlsProxyParams(result, proxy);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function h2Connect(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=h2-connect,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username="${proxy.username}"`, "username");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendHeaders(result, proxy);
  warnMaxStreamsIfNeeded(proxy);
  result.appendIfPresent(
    `,max-streams=${proxy["max-streams"]}`,
    "max-streams"
  );
  appendTlsProxyParams(result, proxy);
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  appendShadowTLS(result, proxy);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function v2ray(proxy, includeUnsupportedProxy) {
  const isVless = proxy.type === "vless";
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username=${proxy.uuid}`, "uuid");
  if (!isVless) {
    const encryptMethod = formatSurgeVmessEncryptMethod(proxy.cipher);
    if (encryptMethod) {
      result.append(`,encrypt-method=${encryptMethod}`);
    }
  }
  if (isVless) {
    appendVlessParams(result, proxy);
  } else {
    handleTransport(result, proxy, includeUnsupportedProxy);
    const aead = isPresent2(proxy, "aead") ? proxy.aead : proxy.alterId === 0;
    result.append(`,vmess-aead=${aead}`);
    result.appendIfPresent(`,tls=${proxy.tls}`, "tls");
    appendTlsProxyParams(result, proxy, Boolean(proxy.tls));
  }
  appendShadowTLS(result, proxy);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function appendVlessParams(result, proxy) {
  const network = proxy.network ?? "tcp";
  const reality = proxy["reality-opts"];
  const tls = proxy.tls || reality;
  if (!["tcp", "raw", "none", "ws", "grpc", "xhttp"].includes(network)) {
    throw unsupported(`VLESS network ${network} is unsupported`);
  }
  if (proxy.encryption && /[,\r\n"']/.test(proxy.encryption)) {
    throw unsupported("VLESS encryption contains unsupported characters");
  }
  if (!supportsVlessTransportSecurity(proxy)) {
    throw unsupported(
      "Unsupported VLESS transport, TLS or flow combination"
    );
  }
  if (network === "ws") {
    handleTransport(result, proxy);
  } else if (network === "grpc") {
    result.append(",grpc=true");
    const grpc = proxy["grpc-opts"];
    for (const [key, value] of [
      ["grpc-service-name", grpc?.["grpc-service-name"]],
      ["grpc-mode", grpc?.["_grpc-type"]],
      ["grpc-authority", grpc?.["_grpc-authority"]]
    ]) {
      if (value) result.append(`,${key}=${value}`);
    }
  } else if (network === "xhttp") {
    appendXhttpParams(result, proxy);
  }
  if (proxy.flow) result.append(`,flow=${proxy.flow}`);
  if (proxy.encryption) result.append(`,encryption=${proxy.encryption}`);
  if (reality) {
    result.append(`,reality-public-key=${reality["public-key"]}`);
    if (reality["short-id"]) {
      result.append(`,reality-short-id=${reality["short-id"]}`);
    }
    if (isNotBlank(proxy._pqv)) {
      const verifyKey = proxy._pqv.trim();
      if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(verifyKey)) {
        throw new Error(
          "VLESS reality-mldsa65-verify must be base64 or base64url"
        );
      }
      result.append(`,reality-mldsa65-verify=${verifyKey}`);
    }
    result.appendIfPresent(`,sni="${proxy.sni}"`, "sni");
    appendAlpn(result, proxy);
    appendClientFingerprint(result, proxy);
  } else {
    result.appendIfPresent(`,tls=${proxy.tls}`, "tls");
    appendTlsProxyParams(result, proxy, Boolean(tls));
  }
}
function appendXhttpParams(result, proxy) {
  const xhttp = proxy["xhttp-opts"];
  if (xhttp?.["download-settings"]) {
    throw unsupported("VLESS XHTTP download-settings are unsupported");
  }
  result.append(",xhttp=true");
  const headers = isPlainObject(xhttp?.headers) ? Object.entries(xhttp.headers) : [];
  const host = xhttp?.host ?? headers.find(([key]) => /^host$/i.test(key))?.[1];
  for (const [key, field] of Object.entries(SURGE_XHTTP_FIELDS)) {
    const rawValue = key === "host" ? host : _5.get(xhttp, field);
    if (rawValue == null) continue;
    const rawText = String(rawValue);
    const value2 = stripSurgeQuotes(rawText);
    if (!value2 && key !== "session-table") continue;
    if (/[\r\n]/.test(rawText) || value2.includes('"')) {
      throw unsupported(
        `VLESS xhttp-${key} contains unsupported characters`
      );
    }
    const parameter = !value2 || /[,'\s]/.test(value2) ? quoteSurgeValue(value2) : value2;
    result.append(`,xhttp-${key}=${parameter}`);
  }
  const extraHeaders = headers.filter(([key]) => !/^host$/i.test(key));
  if (extraHeaders.some(
    ([key, value2]) => /[,="':|\r\n]/.test(key) || /[\r\n]/.test(String(value2))
  )) {
    throw unsupported("VLESS xhttp-headers contain unsupported characters");
  }
  const value = formatHeaderMap(Object.fromEntries(extraHeaders), "|");
  if (value) result.append(`,xhttp-headers=${quoteSurgeValue(value)}`);
}
function ssh(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=ssh,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username="${proxy.username}"`, "username");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendSshPrivateKey(result, proxy);
  result.appendIfPresent(
    `,idle-timeout=${proxy["idle-timeout"]}`,
    "idle-timeout"
  );
  result.appendIfPresent(
    `,server-fingerprint="${proxy["server-fingerprint"]}"`,
    "server-fingerprint"
  );
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function http(proxy) {
  const result = new Result(proxy);
  const type = proxy.tls ? "https" : "http";
  result.append(`${proxy.name}=${type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username="${proxy.username}"`, "username");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendHeaders(result, proxy);
  appendTlsProxyParams(result, proxy, Boolean(proxy.tls));
  appendShadowTLS(result, proxy);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function direct(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=direct`);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function socks5(proxy) {
  const result = new Result(proxy);
  const type = proxy.tls ? "socks5-tls" : "socks5";
  result.append(`${proxy.name}=${type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username="${proxy.username}"`, "username");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendTlsProxyParams(result, proxy, Boolean(proxy.tls));
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  appendShadowTLS(result, proxy);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function appendHeaders(result, proxy) {
  const value = formatHeaders(proxy.headers);
  if (isNotBlank(value)) {
    result.append(`,headers=${quoteSurgeValue(value)}`);
  }
}
function formatHeaders(headers) {
  return formatHeaderMap(headers, ";");
}
function formatHeaderMap(headers, separator) {
  if (!headers || typeof headers !== "object") {
    return "";
  }
  return Object.entries(headers).filter(([key, value]) => isNotBlank(key) && value != null).map(([key, value]) => `${key}:${quoteSurgeValue(value)}`).join(separator);
}
function snell(proxy) {
  if (isUnsupportedSnellV6Obfs(proxy)) {
    app_default.error(
      `Platform ${targetPlatform} does not support Snell version ${proxy.version} with obfs`
    );
    return "";
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,version=${proxy.version}`, "version");
  result.appendIfPresent(`,psk=${quoteSnellPsk(proxy.psk)}`, "psk");
  if (Number(proxy.version) === 6) {
    result.appendIfPresent(`,mode=${proxy.mode}`, "mode");
  }
  result.appendIfPresent(`,udp-port=${proxy["udp-port"]}`, "udp-port");
  result.appendIfPresent(
    `,obfs=${proxy["obfs-opts"]?.mode}`,
    "obfs-opts.mode"
  );
  result.appendIfPresent(
    `,obfs-host=${proxy["obfs-opts"]?.host}`,
    "obfs-opts.host"
  );
  result.appendIfPresent(
    `,obfs-uri=${proxy["obfs-opts"]?.path}`,
    "obfs-opts.path"
  );
  appendShadowTLS(result, proxy);
  result.appendIfPresent(`,reuse=${proxy["reuse"]}`, "reuse");
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function tuic(proxy) {
  const result = new Result(proxy);
  let type = proxy.type;
  if (!proxy.token || proxy.token.length === 0) {
    type = "tuic-v5";
  }
  result.append(`${proxy.name}=${type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,uuid=${proxy.uuid}`, "uuid");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  result.appendIfPresent(`,token=${proxy.token}`, "token");
  appendPortHopping(result, proxy);
  appendTlsProxyParams(result, proxy);
  appendShadowTLS(result, proxy);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function wireguard(proxy) {
  const peers = Array.isArray(proxy.peers) && proxy.peers.length > 0 ? proxy.peers : [proxy];
  const { ip, ipv6 } = normalizeWireGuardInterface({
    ip: proxy["self-ip"] ?? proxy.ip ?? peers[0].ip,
    ipv6: proxy["self-ip-v6"] ?? proxy.ipv6 ?? peers[0].ipv6
  });
  const keyField = isNotBlank(proxy["private-key-keystore-name"]) ? "private-key-keystore-name" : "private-key";
  const keyValue = proxy[keyField];
  if (!hasNonBlankValue(keyValue) || !ip && !ipv6) {
    throw new Error(
      "Surge WireGuard requires a local address and either private-key or private-key-keystore-name"
    );
  }
  const listenPort = proxy["listen-port"];
  if (listenPort != null && (!/^\d+$/.test(`${listenPort}`.trim()) || listenPort < 1 || listenPort > 65535)) {
    throw new Error(
      "Surge WireGuard listen-port must be between 1 and 65535"
    );
  }
  const sectionName = getIfNotBlank(proxy["section-name"], proxy.name).trim();
  const policy = wireguardPolicy({
    ...proxy,
    "section-name": sectionName,
    "underlying-proxy": listenPort == null ? proxy["underlying-proxy"] : void 0
  });
  const result = new Result(proxy);
  result.append(`# > WireGuard Proxy ${proxy.name}
# ${policy}
# > WireGuard Section ${proxy.name}
[WireGuard ${sectionName}]
${keyField} = ${keyValue}`);
  if (ip) result.append(`
self-ip = ${ip}`);
  if (ipv6) result.append(`
self-ip-v6 = ${ipv6}`);
  const dns = proxy["dns-server"] ?? proxy.dns;
  const dnsServers = Array.isArray(dns) ? dns.join(", ") : dns;
  if (isNotBlank(dnsServers)) result.append(`
dns-server = ${dnsServers}`);
  result.appendIfPresent(`
mtu = ${proxy.mtu}`, "mtu");
  if (isPresent2(proxy, "prefer-ipv6")) {
    result.append(`
prefer-ipv6 = ${proxy["prefer-ipv6"]}`);
  } else if (["ipv6-prefer", "prefer-v6"].includes(proxy["ip-version"])) {
    result.append(`
prefer-ipv6 = true`);
  }
  const allowPeerAccess = proxy["allow-peer-access"] ?? proxy["accept-incoming"];
  if (listenPort == null && allowPeerAccess != null) {
    result.append(`
allow-peer-access = ${allowPeerAccess}`);
  }
  const peerPassthroughPorts = proxy["peer-passthrough-ports"];
  const peerPassthroughPortsValue = Array.isArray(peerPassthroughPorts) ? peerPassthroughPorts.join(", ") : peerPassthroughPorts;
  if (isNotBlank(peerPassthroughPortsValue)) {
    result.append(
      `
peer-passthrough-ports = ${peerPassthroughPortsValue}`
    );
  }
  result.appendIfPresent(`
listen-port = ${listenPort}`, "listen-port");
  const singlePeerDefaults = peers.length === 1 ? proxy : {};
  const defaultAllowedIps = peers.length === 1 && listenPort == null && (allowPeerAccess == null || /^false$/i.test(`${allowPeerAccess}`.trim())) ? [ip && "0.0.0.0/0", ipv6 && "::/0"].filter(Boolean).join(",") : void 0;
  for (const peer of peers) {
    const routes = peer["allowed-ips"] ?? singlePeerDefaults["allowed-ips"];
    const allowedIps = stripSurgeQuotes(
      Array.isArray(routes) ? routes.join(",") : routes
    ) || defaultAllowedIps;
    if (!hasNonBlankValue(peer["public-key"]) || !allowedIps) {
      throw new Error(
        "Surge WireGuard peers require public-key and allowed-ips"
      );
    }
    let endpoint = peer.endpoint;
    if (!isNotBlank(endpoint) && isNotBlank(peer.server) && hasNonBlankValue(peer.port)) {
      const server = peer.server.trim();
      endpoint = `${isIPv6(server) ? `[${server}]` : server}:${peer.port}`;
    }
    if (!isNotBlank(endpoint) && listenPort == null) {
      throw new Error(
        "Surge WireGuard peers require endpoint without listen-port"
      );
    }
    let clientId = stripSurgeQuotes(peer["client-id"] ?? peer.reserved);
    if (Array.isArray(clientId)) {
      clientId = clientId.join("/");
    } else if (/^[\da-f]{6}$/i.test(clientId)) {
      clientId = `0x${clientId}`;
    }
    const fields = {
      "public-key": peer["public-key"],
      "allowed-ips": quoteSurgeValue(allowedIps),
      endpoint,
      keepalive: peer["persistent-keepalive"] ?? peer.keepalive ?? peer["persistent-keepalive-interval"] ?? proxy["persistent-keepalive"] ?? proxy.keepalive,
      "client-id": clientId,
      "preshared-key": peer["preshared-key"] ?? peer["pre-shared-key"] ?? singlePeerDefaults["preshared-key"] ?? singlePeerDefaults["pre-shared-key"]
    };
    const options = Object.entries(fields).filter(([, value]) => hasNonBlankValue(value)).map(([key, value]) => `${key} = ${value}`).join(", ");
    result.append(`
peer = (${options})`);
  }
  return result.toString();
}
function wireguardPolicy(proxy) {
  const sectionName = getIfNotBlank(proxy["section-name"])?.trim();
  if (!sectionName) throw new Error("Surge WireGuard requires section-name");
  const sectionNameValue = sectionName.includes(",") ? quoteSurgeValue(sectionName) : sectionName;
  const result = new Result(proxy);
  result.append(`${proxy.name}=wireguard,section-name=${sectionNameValue}`);
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function hysteria2(proxy) {
  const obfsPasswordField = {
    salamander: "salamander-password",
    gecko: "gecko-password"
  }[proxy.obfs];
  if (proxy["obfs-password"] && !obfsPasswordField) {
    throw unsupported(`only salamander and gecko obfs are supported`);
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=hysteria2,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendPortHopping(result, proxy);
  if (proxy["obfs-password"] && obfsPasswordField) {
    result.append(
      `,${obfsPasswordField}=${quoteProxyValue(proxy["obfs-password"])}`
    );
  }
  appendTlsProxyParams(result, proxy);
  appendShadowTLS(result, proxy);
  result.appendIfPresent(
    `,download-bandwidth=${`${proxy["down"]}`.match(/\d+/)?.[0] || 0}`,
    "down"
  );
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function handleTransport(result, proxy, includeUnsupportedProxy) {
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      result.append(`,ws=true`);
      if (isPresent2(proxy, "ws-opts")) {
        if (proxy["ws-opts"]["v2ray-http-upgrade"]) {
          result.append(",ws-http-upgrade=true");
        }
        result.appendIfPresent(
          `,ws-path=${proxy["ws-opts"].path}`,
          "ws-opts.path"
        );
        if (isPresent2(proxy, "ws-opts.headers")) {
          const headers = proxy["ws-opts"].headers;
          const value = formatHeaderMap(headers, "|");
          if (isNotBlank(value)) {
            result.append(`,ws-headers=${quoteSurgeValue(value)}`);
          }
        }
      }
    } else {
      if (includeUnsupportedProxy && ["http"].includes(proxy.network)) {
        app_default.info(
          `Include Unsupported Proxy: network ${proxy.network} -> tcp`
        );
      } else if (["tcp"].includes(proxy.network) && proxy["reality-opts"]) {
        throw unsupported(`reality is unsupported`);
      } else if (!["tcp"].includes(proxy.network)) {
        throw unsupported(`network ${proxy.network} is unsupported`);
      }
    }
  }
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/surgemac.js
import { Base64 as Base643 } from "js-base64";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/naive.js
function getNaiveProtocol(proxy) {
  const protocol = String(proxy.protocol ?? "").trim().toLowerCase();
  if (protocol) return protocol;
  return [true, 1, "1", "true", "on"].includes(proxy.quic) ? "quic" : "https";
}
function formatNaiveHeaders(headers) {
  if (typeof headers === "string") return headers.replace(/\r?\n/g, "\r\n");
  if (!isPlainObject(headers)) return;
  const lines = [];
  for (const [name, values] of Object.entries(headers)) {
    const value = Array.isArray(values) ? values[0] : values;
    if (!name || /[:\r\n]/.test(name) || value == null || /[\r\n]/.test(value))
      continue;
    lines.push(`${name}: ${value}`);
  }
  return lines.join("\r\n");
}
function parseNaiveHeaders(headers) {
  if (isPlainObject(headers)) return headers;
  if (typeof headers !== "string") return;
  const entries = /* @__PURE__ */ new Map();
  for (const line of headers.split(/\r?\n/)) {
    const separator = line.indexOf(":");
    if (separator < 1) continue;
    const name = line.slice(0, separator).trim();
    if (!name) continue;
    entries.set(name.toLowerCase(), [
      name,
      line.slice(separator + 1).trim()
    ]);
  }
  if (entries.size) return Object.fromEntries(entries.values());
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/clashmeta.js
var ipVersions2 = {
  dual: "dual",
  "v4-only": "ipv4",
  "v6-only": "ipv6",
  "prefer-v4": "ipv4-prefer",
  "prefer-v6": "ipv6-prefer"
};
function warnMihomoUnsupportedEchDns(proxy, echOpts, echOptsPath) {
  if (!isPlainObject(echOpts) || !isNotBlank(echOpts[ECH_DNS_FIELD])) {
    return;
  }
  const queryServerName = isNotBlank(echOpts["query-server-name"]) ? echOpts["query-server-name"] : "\u8FD9\u91CC\u662F query-server-name";
  app_default.warn(
    `mihomo \u4E0D\u652F\u6301\u5728 ech-opts \u4E2D\u914D\u7F6E ECH DNS. \u5982\u9700\u8DDF\u8282\u70B9 ECH \u914D\u7F6E\u4E00\u81F4, \u8BF7\u5728 mihomo \u914D\u7F6E\u6587\u4EF6\u91CC\u8BBE\u7F6E dns["nameserver-policy"]["${queryServerName}"] = ["${echOpts[ECH_DNS_FIELD]}"].`
  );
}
function warnMihomoUnsupportedEchDnsFields(proxy, type) {
  if (type === "internal") {
    return;
  }
  warnMihomoUnsupportedEchDns(proxy, proxy["ech-opts"], "ech-opts");
  warnMihomoUnsupportedEchDns(
    proxy,
    proxy["xhttp-opts"]?.["download-settings"]?.["ech-opts"],
    "xhttp-opts.download-settings.ech-opts"
  );
}
function ClashMeta_Producer({ forSingBox = false } = {}) {
  const type = "ALL";
  const produce2 = (proxies, type2, opts = {}) => {
    const list = proxies.filter((proxy) => {
      if (!supportsTrustTunnelClientRandomOptions(proxy, "Mihomo")) {
        return false;
      }
      if (opts["include-unsupported-proxy"]) return true;
      if (isTrojanGrpcH2c(proxy)) {
        app_default.error(
          `mihomo does not support Trojan gRPC over h2c. Proxy ${proxy.name} has been filtered.`
        );
        return false;
      }
      if (proxy.type === "h2-connect") {
        app_default.error(
          `mihomo does not support HTTP/2 CONNECT proxy type. Proxy ${proxy.name} has been filtered.`
        );
        return false;
      }
      if (proxy.type === "masque-surge") {
        app_default.error(
          `mihomo does not support Surge MASQUE proxy type. Proxy ${proxy.name} has been filtered.`
        );
        return false;
      }
      if (hasRootHeaders(proxy) && proxy.type === "trusttunnel") {
        app_default.error(
          `mihomo does not support headers for TrustTunnel proxy ${proxy.name}. Proxy has been filtered.`
        );
        return false;
      }
      if (!supportsShadowsocksV2rayPluginMode(proxy, ["websocket"])) {
        return false;
      } else if (proxy.type === "snell" && !supportsMihomoSnell(proxy)) {
        return false;
      } else if (hasMihomoShadowTls(proxy) && (![
        "ss",
        "snell",
        "vmess",
        "vless",
        "trojan",
        "anytls"
      ].includes(proxy.type) || !isSupportedMihomoVersion(
        getMihomoShadowTlsVersion(proxy),
        ["ss", "snell"].includes(proxy.type) ? [1, 2, 3] : [0, 1, 2, 3]
      ))) {
        return false;
      } else if (proxy.type === "vless" && proxy.network === "xhttp" && hasMihomoShadowTls(
        proxy["xhttp-opts"]?.["download-settings"]
      ) && !isSupportedMihomoVersion(
        getMihomoShadowTlsVersion(
          proxy["xhttp-opts"]["download-settings"]
        ),
        [0, 1, 2, 3]
      )) {
        return false;
      } else if (hasMihomoSnellShadowTlsObfsConflict(proxy)) {
        app_default.error(
          `Platform Mihomo does not support Snell shadow-tls with obfs for proxy ${proxy.name}. Proxy has been filtered.`
        );
        return false;
      } else if (proxy.type === "juicity") {
        return false;
      } else if (proxy.type === "naive" && !supportsMihomoNaive(proxy)) {
        return false;
      } else if (["ss"].includes(proxy.type) && ![
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "aes-128-ccm",
        "aes-192-ccm",
        "aes-256-ccm",
        "aes-128-gcm-siv",
        "aes-256-gcm-siv",
        "chacha20-ietf",
        "chacha20",
        "xchacha20",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "chacha8-ietf-poly1305",
        "xchacha8-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "lea-128-gcm",
        "lea-192-gcm",
        "lea-256-gcm",
        "rabbit128-poly1305",
        "aegis-128l",
        "aegis-256",
        "aez-384",
        "deoxys-ii-256-128",
        "rc4-md5",
        "none"
      ].includes(proxy.cipher)) {
        return false;
      } else if (["anytls"].includes(proxy.type) && proxy.network && (!["tcp"].includes(proxy.network) || ["tcp"].includes(proxy.network) && proxy["reality-opts"])) {
        return false;
      } else if (!["vless"].includes(proxy.type) && ["xhttp"].includes(proxy.network)) {
        return false;
      }
      return true;
    }).map((proxy) => {
      warnMihomoUnsupportedEchDnsFields(proxy, type2);
      restoreShadowTLSProxyOpts(proxy);
      if (proxy["reality-opts"] && !proxy["client-fingerprint"]) {
        proxy["client-fingerprint"] = "chrome";
      }
      if (proxy.type === "vmess") {
        if (isPresent2(proxy, "aead")) {
          if (proxy.aead) {
            proxy.alterId = 0;
          }
          delete proxy.aead;
        }
        if (isPresent2(proxy, "sni")) {
          proxy.servername = proxy.sni;
          delete proxy.sni;
        }
        proxy.cipher = normalizeVmessSecurity(proxy.cipher);
      } else if (proxy.type === "naive" && !forSingBox) {
        proxy.protocol = getNaiveProtocol(proxy);
        const { udp, uot, version } = getUdpOverTcpOptions(proxy);
        if (udp != null) proxy.udp = udp;
        if (uot != null) proxy["udp-over-tcp"] = uot;
        if (version != null)
          proxy["udp-over-tcp-version"] = version;
        delete proxy.uot;
        if (proxy["extra-headers"] != null) {
          proxy["extra-headers"] = formatNaiveHeaders(
            proxy["extra-headers"]
          );
        }
        if (proxy["ca-str"]) proxy.ca = proxy["ca-str"];
        delete proxy["ca-str"];
        delete proxy.quic;
        delete proxy["quic-congestion-control"];
        delete proxy["congestion-controller"];
        delete proxy["udp-nameserver"];
        delete proxy["skip-cert-verify"];
        delete proxy["client-fingerprint"];
        delete proxy.alpn;
        delete proxy["stream-receive-window"];
        delete proxy["connection-receive-window"];
        delete proxy["connection-rotation-interval"];
      } else if (proxy.type === "tuic") {
        if (isPresent2(proxy, "alpn")) {
          proxy.alpn = Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn];
        }
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
        }
        if ((!proxy.token || proxy.token.length === 0) && !isPresent2(proxy, "version")) {
          proxy.version = 5;
        }
      } else if (proxy.type === "hysteria") {
        if (isPresent2(proxy, "auth_str") && !isPresent2(proxy, "auth-str")) {
          proxy["auth-str"] = proxy["auth_str"];
        }
        if (isPresent2(proxy, "alpn")) {
          proxy.alpn = Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn];
        }
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
        }
      } else if (proxy.type === "wireguard") {
        proxy.keepalive = proxy.keepalive ?? proxy["persistent-keepalive"];
        proxy["persistent-keepalive"] = proxy.keepalive;
        proxy["preshared-key"] = proxy["preshared-key"] ?? proxy["pre-shared-key"];
        proxy["pre-shared-key"] = proxy["preshared-key"];
        proxy.ip = getWireGuardAddressWithCIDR(proxy, "ipv4");
        proxy.ipv6 = getWireGuardAddressWithCIDR(proxy, "ipv6");
      } else if (proxy.type === "vless") {
        if (isPresent2(proxy, "sni")) {
          proxy.servername = proxy.sni;
          delete proxy.sni;
        }
        if (proxy.network === "xhttp" && !proxy._mihomo_xhttp_download && proxy["xhttp-opts"]?.["download-settings"]) {
          const ds = proxy["xhttp-opts"]["download-settings"];
          if (proxy.tls && ds.tls && proxy["reality-opts"] && !ds["reality-opts"]) {
            ds["reality-opts"] = { "public-key": "" };
          }
        }
      } else if (["anytls"].includes(proxy.type) && proxy.reuse != null && !proxy.reuse) {
        proxy["disable-reuse"] = true;
        delete proxy.reuse;
      }
      if (isPresent2(proxy, "plugin-opts.mux")) {
        proxy["plugin-opts"].mux = normalizePluginMuxBooleanValue(
          proxy["plugin-opts"].mux
        );
      }
      if (proxy.type === "snell") {
        const version = Number(proxy.version ?? 1);
        if (proxy.version != null && Number.isInteger(version)) {
          proxy.version = version;
        }
        if (version < 3) delete proxy.udp;
        if (version < 6) delete proxy.mode;
        const shadowTLSOpts = getMihomoShadowTlsOpts(proxy);
        if (shadowTLSOpts) {
          proxy["obfs-opts"] = {
            ...shadowTLSOpts,
            mode: "shadow-tls"
          };
          delete proxy.plugin;
          delete proxy["plugin-opts"];
        }
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "http") {
        let httpPath = proxy["http-opts"]?.path;
        if (isPresent2(proxy, "http-opts.path") && !Array.isArray(httpPath)) {
          proxy["http-opts"].path = [httpPath];
        }
        let httpHost = proxy["http-opts"]?.headers?.Host;
        if (isPresent2(proxy, "http-opts.headers.Host") && !Array.isArray(httpHost)) {
          proxy["http-opts"].headers.Host = [httpHost];
        }
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "h2") {
        let path = proxy["h2-opts"]?.path;
        if (isPresent2(proxy, "h2-opts.path") && Array.isArray(path)) {
          proxy["h2-opts"].path = path[0];
        }
        let host = proxy["h2-opts"]?.host ?? proxy["h2-opts"]?.headers?.host ?? proxy["h2-opts"]?.headers?.Host;
        if (isPresent2(proxy, "h2-opts.host") || isPresent2(proxy, "h2-opts.headers.host") || isPresent2(proxy, "h2-opts.headers.Host")) {
          proxy["h2-opts"].host = Array.isArray(host) ? host : [host];
        }
        if (proxy["h2-opts"]?.headers) {
          delete proxy["h2-opts"].headers.host;
          delete proxy["h2-opts"].headers.Host;
          if (Object.keys(proxy["h2-opts"].headers).length === 0) {
            delete proxy["h2-opts"].headers;
          }
        }
      }
      if (["ws"].includes(proxy.network)) {
        const networkOptsKey = `${proxy.network}-opts`;
        proxy[networkOptsKey] = proxy[networkOptsKey] || {};
        if (!proxy[networkOptsKey].path) {
          proxy[networkOptsKey].path = "/";
        }
        normalizeWebSocketEarlyDataPath(proxy[networkOptsKey]);
      }
      if (proxy["plugin-opts"]?.tls) {
        if (isPresent2(proxy, "skip-cert-verify")) {
          proxy["plugin-opts"]["skip-cert-verify"] = proxy["plugin-opts"]["skip-cert-verify"] || proxy["skip-cert-verify"];
        }
      }
      if ([
        "trojan",
        "tuic",
        "hysteria",
        "hysteria2",
        "juicity",
        "anytls",
        "trusttunnel",
        "naive",
        "masque",
        "shadowquic"
      ].includes(proxy.type) && !isTrojanGrpcH2c(proxy)) {
        delete proxy.tls;
      }
      if (proxy["tls-fingerprint"]) {
        proxy.fingerprint = proxy["tls-fingerprint"];
      }
      delete proxy["tls-fingerprint"];
      if (proxy["underlying-proxy"]) {
        proxy["dialer-proxy"] = proxy["underlying-proxy"];
      }
      delete proxy["underlying-proxy"];
      if (isPresent2(proxy, "tls") && typeof proxy.tls !== "boolean") {
        delete proxy.tls;
      }
      delete proxy.subName;
      delete proxy.collectionName;
      delete proxy.id;
      delete proxy.resolved;
      delete proxy["no-resolve"];
      delete proxy["ip-cidr"];
      delete proxy["ipv6-cidr"];
      if (type2 !== "internal" || opts["delete-underscore-fields"]) {
        for (const key in proxy) {
          if (proxy[key] == null || /^_/i.test(key)) {
            delete proxy[key];
          }
        }
        deleteHttpUpgradeEarlyDataMetadata(
          proxy[`${proxy.network}-opts`]
        );
      }
      if (["grpc"].includes(proxy.network) && proxy[`${proxy.network}-opts`]) {
        delete proxy[`${proxy.network}-opts`]["_grpc-type"];
        delete proxy[`${proxy.network}-opts`]["_grpc-authority"];
      }
      if (proxy["ip-version"]) {
        proxy["ip-version"] = ipVersions2[proxy["ip-version"]] || proxy["ip-version"];
      }
      return proxy;
    });
    return produceProxyListOutput(list, type2, opts);
  };
  return { type, produce: produce2 };
}
function hasRootHeaders(proxy) {
  return proxy?.headers && typeof proxy.headers === "object" && Object.keys(proxy.headers).length > 0;
}
function isSupportedMihomoVersion(version, supportedVersions) {
  if (version == null) {
    return true;
  }
  const normalized = typeof version === "string" ? version.trim() : `${version}`;
  if (!normalized) {
    return false;
  }
  const parsed = Number(normalized);
  return Number.isInteger(parsed) && supportedVersions.includes(parsed);
}
function supportsMihomoNaive(proxy) {
  const protocol = getNaiveProtocol(proxy);
  if (!["https", "quic", "http"].includes(protocol)) return false;
  if (protocol === "http" && proxy["ech-opts"]?.enable) return false;
  const { version } = getUdpOverTcpOptions(proxy);
  if (version != null && ![0, 1, 2].includes(version)) return false;
  const ca = proxy["ca-str"] || proxy.ca;
  if (protocol !== "http" && ca && !/-----BEGIN CERTIFICATE-----/.test(ca)) {
    app_default.error(
      `Mihomo NaiveProxy ${proxy.name} requires PEM content in ca. Proxy has been filtered.`
    );
    return false;
  }
  for (const key of [
    "insecure-concurrency",
    "idle-timeout",
    "tunnel-timeout"
  ]) {
    const value = proxy[key];
    if (value != null && (!/^\d+$/.test(value) || Number(value) > 2147483647))
      return false;
  }
  return true;
}
function supportsMihomoSnell(proxy) {
  if (!isSupportedMihomoVersion(proxy.version, [0, 1, 2, 3, 4, 5, 6])) {
    return false;
  }
  const isV6 = Number(proxy.version) === 6;
  const { psk, mode, "obfs-opts": obfsOpts } = proxy;
  const obfsModes = ["", "shadow-tls", "restls", "jls"];
  if (!isV6) obfsModes.push("http", "tls");
  let reason;
  if (typeof psk !== "string" && !Number.isFinite(psk)) {
    reason = "missing or invalid PSK";
  } else if (obfsOpts != null && !isPlainObject(obfsOpts)) {
    reason = "obfs-opts must be a mapping";
  } else if (!obfsModes.includes(obfsOpts?.mode ?? "")) {
    reason = "unsupported obfs-opts.mode";
  } else if (isV6) {
    if (!isValidSnellV6Psk(psk)) {
      reason = "PSK must be 12 to 255 UTF-8 bytes";
    } else if (mode != null && mode !== "" && !SNELL_V6_MODES.includes(mode)) {
      reason = "unsupported mode";
    }
  }
  if (!reason) return true;
  app_default.error(`Mihomo Snell proxy ${proxy.name} has been filtered. ${reason}.`);
  return false;
}
function hasMihomoShadowTls(proxy) {
  return Boolean(getMihomoShadowTlsOpts(proxy));
}
function hasMihomoSnellShadowTlsObfsConflict(proxy) {
  return proxy?.type === "snell" && proxy?.plugin === "shadow-tls" && (isPresent2(proxy, "obfs-opts.mode") || isPresent2(proxy, "obfs-opts.host") || isPresent2(proxy, "obfs-opts.path"));
}
function getMihomoShadowTlsVersion(proxy) {
  return getMihomoShadowTlsOpts(proxy)?.version;
}
function getMihomoShadowTlsOpts(proxy) {
  if (proxy?.plugin === "shadow-tls" && proxy?.["plugin-opts"]) {
    return proxy["plugin-opts"];
  }
  if (proxy?.type === "snell" && proxy?.["obfs-opts"]?.mode === "shadow-tls") {
    return proxy["obfs-opts"];
  }
  return void 0;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/surgemac.js
var targetPlatform2 = "SurgeMac";
var surge_Producer = Surge_Producer();
function SurgeMac_Producer() {
  const produce2 = (proxy, type, opts = {}) => {
    switch (proxy.type) {
      case "external":
        return external(proxy);
      // case 'ssr':
      //     return shadowsocksr(proxy);
      default: {
        if (opts.mihomoExternal || proxy._mihomoExternal) {
          return mihomo(proxy, type, opts) || "";
        }
        try {
          return surge_Producer.produce(proxy, type, opts);
        } catch (e) {
          if (opts.useMihomoExternal && e instanceof SurgeUnsupportedProxyError) {
            const output = mihomo(proxy, type, opts) || "";
            if (!output) {
              throw e;
            }
            app_default.log(
              `${proxy.name} is not supported on ${targetPlatform2}, try to use mihomo(SurgeMac - External Proxy Program) instead`
            );
            return output;
          }
          if (e instanceof SurgeUnsupportedProxyError) {
            throw new Error(
              `${e.message}. Surge for macOS \u53EF\u624B\u52A8\u6307\u5B9A\u94FE\u63A5\u53C2\u6570 target=SurgeMac \u6216\u5728 \u540C\u6B65\u914D\u7F6E \u4E2D\u6307\u5B9A SurgeMac \u6765\u542F\u7528 mihomo \u652F\u63F4 Surge \u672C\u8EAB\u4E0D\u652F\u6301\u7684\u534F\u8BAE`
            );
          }
          throw e;
        }
      }
    }
  };
  return { produce: produce2 };
}
function external(proxy) {
  const result = new Result(proxy);
  if (!proxy.exec || !proxy["local-port"]) {
    throw new Error(`${proxy.type}: exec and local-port are required`);
  }
  result.append(
    `${proxy.name}=external,exec="${proxy.exec}",local-port=${proxy["local-port"]}`
  );
  if (Array.isArray(proxy.args)) {
    proxy.args.map((args) => {
      result.append(`,args="${args}"`);
    });
  }
  if (Array.isArray(proxy.addresses)) {
    proxy.addresses.map((addresses) => {
      result.append(`,addresses=${addresses}`);
    });
  }
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  appendSurgePolicyParameters(result, proxy);
  return result.toString();
}
function mihomo(proxy, type, opts) {
  const clashProxy = ClashMeta_Producer().produce([proxy], "internal")?.[0];
  if (clashProxy) {
    let localPort = opts?.localPort || proxy._localPort || 65535;
    const ipv6 = ["ipv4", "v4-only"].includes(proxy["ip-version"]) ? false : true;
    const dns = {
      enable: true,
      ipv6,
      "default-nameserver": opts?.defaultNameserver || proxy._defaultNameserver || [
        "180.76.76.76",
        "52.80.52.52",
        "119.28.28.28",
        "223.6.6.6"
      ],
      nameserver: opts?.nameserver || proxy._nameserver || [
        "https://doh.pub/dns-query",
        "https://dns.alidns.com/dns-query",
        "https://doh-pure.onedns.net/dns-query"
      ]
    };
    const merge = opts?.merge || proxy._merge;
    let result;
    if (merge) {
      const socks55 = {
        name: proxy.name,
        type: "socks5",
        server: "127.0.0.1",
        port: localPort,
        udp: true
      };
      result = surge_Producer.produce(socks55, "socks5", opts);
      opts._merged = opts._merged || {
        name: opts?.mergeName || proxy._mergeName || "mihomo merged",
        exec: opts?.exec || proxy._exec || "/usr/local/bin/mihomo",
        config: {
          // 最后输出的时候加
          // 'mixed-port':,
          ipv6,
          mode: "global",
          dns,
          proxies: [],
          "proxy-groups": [
            {
              name: "GLOBAL",
              type: "fallback",
              proxies: []
            }
          ],
          listeners: []
        }
      };
      const proxyName = `${localPort}`;
      opts._merged.config.listeners.push({
        name: `socks5-${localPort}`,
        type: "socks",
        port: localPort,
        listen: "127.0.0.1",
        udp: true,
        proxy: proxyName
      });
      opts._merged.config["proxy-groups"][0].proxies.push(proxyName);
      opts._merged.config.proxies.push({
        ...clashProxy,
        name: proxyName
      });
      const configOverride = opts?.config || proxy._config;
      if (configOverride) {
        opts._merged.configOverride = {
          ...opts._merged.configOverride || {},
          ...configOverride
        };
      }
    } else {
      const external_proxy = {
        name: proxy.name,
        type: "external",
        udp: true,
        exec: opts?.exec || proxy._exec || "/usr/local/bin/mihomo",
        "local-port": localPort,
        args: [
          "-config",
          Base643.encode(
            JSON.stringify({
              "mixed-port": localPort,
              ipv6,
              mode: "global",
              dns,
              proxies: [
                {
                  ...clashProxy,
                  name: "proxy"
                }
              ],
              "proxy-groups": [
                {
                  name: "GLOBAL",
                  type: "select",
                  proxies: ["proxy"]
                }
              ],
              ...opts?.config || proxy._config || {}
            })
          )
        ],
        addresses: []
      };
      if (isIP2(proxy.server)) {
        external_proxy.addresses.push(proxy.server);
      } else {
        app_default.warn(
          `Platform ${targetPlatform2}, proxy type ${proxy.type}: addresses should be an IP address, but got ${proxy.server}`
        );
      }
      result = external(external_proxy);
    }
    opts.localPort = localPort - 1;
    return result;
  }
}
function isIP2(ip) {
  return isIPv4(ip) || isIPv6(ip);
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/clash.js
function Clash_Producer() {
  const type = "ALL";
  const produce2 = (proxies, type2, opts = {}) => {
    const list = proxies.filter((proxy) => {
      if (opts["include-unsupported-proxy"]) return true;
      if (isTrojanGrpcH2c(proxy)) {
        app_default.error(
          `Clash does not support Trojan gRPC over h2c. Proxy ${proxy.name} has been filtered.`
        );
        return false;
      }
      if (![
        "ss",
        "ssr",
        "vmess",
        "vless",
        "socks5",
        "http",
        "snell",
        "trojan",
        "wireguard"
      ].includes(proxy.type) || proxy.type === "ss" && ![
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "rc4-md5",
        "chacha20-ietf",
        "xchacha20",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305"
      ].includes(proxy.cipher) || proxy.type === "snell" && proxy.version >= 4 || proxy.type === "vless" && (typeof proxy.flow !== "undefined" || proxy["reality-opts"])) {
        return false;
      } else if (["ws"].includes(proxy.network) && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
        return false;
      } else if (proxy["underlying-proxy"] || proxy["dialer-proxy"]) {
        app_default.error(
          `Clash \u4E0D\u652F\u6301\u524D\u7F6E\u4EE3\u7406\u5B57\u6BB5. \u5DF2\u8FC7\u6EE4\u8282\u70B9 ${proxy.name}`
        );
        return false;
      }
      return true;
    }).map((proxy) => {
      if (proxy.type === "vmess") {
        if (isPresent2(proxy, "aead")) {
          if (proxy.aead) {
            proxy.alterId = 0;
          }
          delete proxy.aead;
        }
        if (isPresent2(proxy, "sni")) {
          proxy.servername = proxy.sni;
          delete proxy.sni;
        }
        proxy.cipher = normalizeClashVmessSecurity(proxy.cipher);
      } else if (proxy.type === "wireguard") {
        proxy.keepalive = proxy.keepalive ?? proxy["persistent-keepalive"];
        proxy["persistent-keepalive"] = proxy.keepalive;
        proxy["preshared-key"] = proxy["preshared-key"] ?? proxy["pre-shared-key"];
        proxy["pre-shared-key"] = proxy["preshared-key"];
      } else if (proxy.type === "snell" && proxy.version < 3) {
        delete proxy.udp;
      } else if (proxy.type === "vless") {
        if (isPresent2(proxy, "sni")) {
          proxy.servername = proxy.sni;
          delete proxy.sni;
        }
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "http") {
        let httpPath = proxy["http-opts"]?.path;
        if (isPresent2(proxy, "http-opts.path") && !Array.isArray(httpPath)) {
          proxy["http-opts"].path = [httpPath];
        }
        let httpHost = proxy["http-opts"]?.headers?.Host;
        if (isPresent2(proxy, "http-opts.headers.Host") && !Array.isArray(httpHost)) {
          proxy["http-opts"].headers.Host = [httpHost];
        }
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "h2") {
        let path = proxy["h2-opts"]?.path;
        if (isPresent2(proxy, "h2-opts.path") && Array.isArray(path)) {
          proxy["h2-opts"].path = path[0];
        }
        let host = proxy["h2-opts"]?.host ?? proxy["h2-opts"]?.headers?.host ?? proxy["h2-opts"]?.headers?.Host;
        if (isPresent2(proxy, "h2-opts.host") || isPresent2(proxy, "h2-opts.headers.host") || isPresent2(proxy, "h2-opts.headers.Host")) {
          proxy["h2-opts"].host = Array.isArray(host) ? host : [host];
        }
        if (proxy["h2-opts"]?.headers) {
          delete proxy["h2-opts"].headers.host;
          delete proxy["h2-opts"].headers.Host;
          if (Object.keys(proxy["h2-opts"].headers).length === 0) {
            delete proxy["h2-opts"].headers;
          }
        }
      }
      if (["ws"].includes(proxy.network)) {
        const networkOptsKey = `${proxy.network}-opts`;
        proxy[networkOptsKey] = proxy[networkOptsKey] || {};
        if (!proxy[networkOptsKey].path) {
          proxy[networkOptsKey].path = "/";
        }
        normalizeWebSocketEarlyDataPath(proxy[networkOptsKey]);
      }
      if (proxy["plugin-opts"]?.tls) {
        if (isPresent2(proxy, "skip-cert-verify")) {
          proxy["plugin-opts"]["skip-cert-verify"] = proxy["plugin-opts"]["skip-cert-verify"] || proxy["skip-cert-verify"];
        }
      }
      if ([
        "trojan",
        "tuic",
        "hysteria",
        "hysteria2",
        "juicity",
        "anytls",
        "trusttunnel",
        "naive"
      ].includes(proxy.type) && !isTrojanGrpcH2c(proxy)) {
        delete proxy.tls;
      }
      if (proxy["tls-fingerprint"]) {
        proxy.fingerprint = proxy["tls-fingerprint"];
      }
      delete proxy["tls-fingerprint"];
      if (isPresent2(proxy, "tls") && typeof proxy.tls !== "boolean") {
        delete proxy.tls;
      }
      delete proxy.subName;
      delete proxy.collectionName;
      delete proxy.id;
      delete proxy.resolved;
      delete proxy["no-resolve"];
      delete proxy["ip-cidr"];
      delete proxy["ipv6-cidr"];
      if (type2 !== "internal") {
        for (const key in proxy) {
          if (proxy[key] == null || /^_/i.test(key)) {
            delete proxy[key];
          }
        }
        deleteHttpUpgradeEarlyDataMetadata(
          proxy[`${proxy.network}-opts`]
        );
      }
      if (["grpc"].includes(proxy.network) && proxy[`${proxy.network}-opts`]) {
        delete proxy[`${proxy.network}-opts`]["_grpc-type"];
        delete proxy[`${proxy.network}-opts`]["_grpc-authority"];
      }
      return proxy;
    });
    return produceProxyListOutput(list, type2, opts);
  };
  return { type, produce: produce2 };
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/stash.js
var VMESS_NETWORKS = ["tcp", "ws", "h2", "http", "grpc"];
var VLESS_REALITY_NETWORKS = [...VMESS_NETWORKS, "xhttp"];
var VLESS_ENCRYPTION = /^mlkem768x25519plus\.(?:native|xorpub|random)\.[01]rtt\.\S+$/;
function Stash_Producer() {
  const type = "ALL";
  const produce2 = (proxies, type2, opts = {}) => {
    const list = proxies.filter((proxy) => {
      if (opts["include-unsupported-proxy"]) return true;
      if (![
        "ss",
        "ssr",
        "vmess",
        "socks5",
        "http",
        "snell",
        "trojan",
        "tuic",
        "vless",
        "wireguard",
        "hysteria",
        "hysteria2",
        "ssh",
        "juicity",
        "anytls",
        "tailscale",
        "trusttunnel",
        "naive",
        "masque",
        "mieru"
      ].includes(proxy.type) || ["ss", "ssr"].includes(proxy.type) && ![
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "rc4-md5",
        "chacha20",
        "chacha20-ietf",
        "xchacha20",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm"
      ].includes(proxy.cipher) || proxy.type === "snell" && proxy.version > 6) {
        return false;
      } else if (proxy.type === "naive" && !["https", "quic"].includes(getNaiveProtocol(proxy))) {
        return false;
      } else if (!supportsShadowsocksV2rayPluginMode(proxy, ["websocket"])) {
        return false;
      } else if (proxy.type === "ss" && proxy.plugin === "shadow-tls" && isPresent2(proxy["plugin-opts"], "version") && ![2, 3].includes(Number(proxy["plugin-opts"].version))) {
        return false;
      } else if (proxy.type === "vmess" && proxy.network && !VMESS_NETWORKS.includes(proxy.network)) {
        return false;
      } else if (proxy.type === "vless" && proxy["reality-opts"] && proxy.network && !VLESS_REALITY_NETWORKS.includes(proxy.network)) {
        return false;
      } else if (proxy.type === "vless" && proxy.network === "xhttp" && proxy.flow === "xtls-rprx-vision" && (typeof proxy.encryption !== "string" || !VLESS_ENCRYPTION.test(proxy.encryption))) {
        return false;
      } else if (["anytls"].includes(proxy.type) && proxy.network && (!["tcp"].includes(proxy.network) || ["tcp"].includes(proxy.network) && proxy["reality-opts"])) {
        return false;
      } else if (!["vless"].includes(proxy.type) && ["xhttp"].includes(proxy.network)) {
        return false;
      } else if (["ws"].includes(proxy.network) && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
        return false;
      }
      return true;
    }).map((proxy) => {
      if (proxy.type === "vmess") {
        if (isPresent2(proxy, "aead")) {
          if (proxy.aead) {
            proxy.alterId = 0;
          }
          delete proxy.aead;
        }
        if (isPresent2(proxy, "sni")) {
          proxy.servername = proxy.sni;
          delete proxy.sni;
        }
        proxy.cipher = normalizeClashVmessSecurity(proxy.cipher);
      } else if (proxy.type === "naive") {
        const protocol = getNaiveProtocol(proxy);
        if (["https", "quic"].includes(protocol)) {
          proxy.quic = protocol === "quic";
          delete proxy.protocol;
        }
        if (proxy["quic-congestion-control"] != null) {
          proxy["congestion-controller"] ??= proxy["quic-congestion-control"];
        }
        delete proxy["quic-congestion-control"];
        if (proxy["extra-headers"] != null) {
          proxy["extra-headers"] = parseNaiveHeaders(
            proxy["extra-headers"]
          );
        }
        const { udp, uot } = getUdpOverTcpOptions(proxy);
        if (udp != null) proxy.udp = udp;
        if (uot != null) proxy["udp-over-tcp"] = uot;
        delete proxy.uot;
      } else if (proxy.type === "tuic") {
        const alpn = (Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn]).filter(isNotBlank);
        proxy.alpn = alpn.length ? alpn : ["h3"];
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
          delete proxy.tfo;
        }
        if ((!proxy.token || proxy.token.length === 0) && !isPresent2(proxy, "version")) {
          proxy.version = 5;
        }
      } else if (proxy.type === "hysteria") {
        if (isPresent2(proxy, "auth_str") && !isPresent2(proxy, "auth-str")) {
          proxy["auth-str"] = proxy["auth_str"];
        }
        if (isPresent2(proxy, "alpn")) {
          proxy.alpn = Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn];
        }
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
          delete proxy.tfo;
        }
        if (isPresent2(proxy, "down") && !isPresent2(proxy, "down-speed")) {
          proxy["down-speed"] = proxy.down;
          delete proxy.down;
        }
        if (isPresent2(proxy, "up") && !isPresent2(proxy, "up-speed")) {
          proxy["up-speed"] = proxy.up;
          delete proxy.up;
        }
        if (isPresent2(proxy, "down-speed")) {
          proxy["down-speed"] = `${proxy["down-speed"]}`.match(/\d+/)?.[0] || 0;
        }
        if (isPresent2(proxy, "up-speed")) {
          proxy["up-speed"] = `${proxy["up-speed"]}`.match(/\d+/)?.[0] || 0;
        }
      } else if (proxy.type === "hysteria2") {
        if (isPresent2(proxy, "password") && !isPresent2(proxy, "auth")) {
          proxy.auth = proxy.password;
          delete proxy.password;
        }
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
          delete proxy.tfo;
        }
        if (isPresent2(proxy, "down") && !isPresent2(proxy, "down-speed")) {
          proxy["down-speed"] = proxy.down;
          delete proxy.down;
        }
        if (isPresent2(proxy, "up") && !isPresent2(proxy, "up-speed")) {
          proxy["up-speed"] = proxy.up;
          delete proxy.up;
        }
        if (isPresent2(proxy, "down-speed")) {
          proxy["down-speed"] = `${proxy["down-speed"]}`.match(/\d+/)?.[0] || 0;
        }
        if (isPresent2(proxy, "up-speed")) {
          proxy["up-speed"] = `${proxy["up-speed"]}`.match(/\d+/)?.[0] || 0;
        }
      } else if (proxy.type === "wireguard") {
        proxy.keepalive = proxy.keepalive ?? proxy["persistent-keepalive"];
        proxy["persistent-keepalive"] = proxy.keepalive;
        proxy["preshared-key"] = proxy["preshared-key"] ?? proxy["pre-shared-key"];
        proxy["pre-shared-key"] = proxy["preshared-key"];
      } else if (proxy.type === "snell" && proxy.version < 3) {
        delete proxy.udp;
      } else if (proxy.type === "ssh" && isPresent2(proxy, "username")) {
        proxy.user ??= proxy.username;
        delete proxy.username;
      } else if (proxy.type === "vless") {
        const download = proxy.network === "xhttp" ? proxy["xhttp-opts"]?.["download-settings"] : void 0;
        for (const endpoint of [proxy, download]) {
          if (isPresent2(endpoint, "servername")) {
            endpoint.sni ??= endpoint.servername;
            delete endpoint.servername;
          }
        }
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "http") {
        let httpPath = proxy["http-opts"]?.path;
        if (isPresent2(proxy, "http-opts.path") && !Array.isArray(httpPath)) {
          proxy["http-opts"].path = [httpPath];
        }
        let httpHost = proxy["http-opts"]?.headers?.Host;
        if (isPresent2(proxy, "http-opts.headers.Host") && !Array.isArray(httpHost)) {
          proxy["http-opts"].headers.Host = [httpHost];
        }
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "h2") {
        let path = proxy["h2-opts"]?.path;
        if (isPresent2(proxy, "h2-opts.path") && Array.isArray(path)) {
          proxy["h2-opts"].path = path[0];
        }
        let host = proxy["h2-opts"]?.host ?? proxy["h2-opts"]?.headers?.host ?? proxy["h2-opts"]?.headers?.Host;
        if (isPresent2(proxy, "h2-opts.host") || isPresent2(proxy, "h2-opts.headers.host") || isPresent2(proxy, "h2-opts.headers.Host")) {
          proxy["h2-opts"].host = Array.isArray(host) ? host : [host];
        }
        if (proxy["h2-opts"]?.headers) {
          delete proxy["h2-opts"].headers.host;
          delete proxy["h2-opts"].headers.Host;
          if (Object.keys(proxy["h2-opts"].headers).length === 0) {
            delete proxy["h2-opts"].headers;
          }
        }
      }
      if (["ws"].includes(proxy.network)) {
        const networkOptsKey = `${proxy.network}-opts`;
        proxy[networkOptsKey] = proxy[networkOptsKey] || {};
        if (!proxy[networkOptsKey].path) {
          proxy[networkOptsKey].path = "/";
        }
        normalizeWebSocketEarlyDataPath(proxy[networkOptsKey]);
      }
      if (proxy["plugin-opts"]?.tls) {
        if (isPresent2(proxy, "skip-cert-verify")) {
          proxy["plugin-opts"]["skip-cert-verify"] = proxy["plugin-opts"]["skip-cert-verify"] || proxy["skip-cert-verify"];
        }
      }
      if ([
        "trojan",
        "tuic",
        "hysteria",
        "hysteria2",
        "juicity",
        "anytls",
        "trusttunnel",
        "naive"
      ].includes(proxy.type)) {
        delete proxy.tls;
      }
      if (proxy["tls-fingerprint"]) {
        proxy["server-cert-fingerprint"] = proxy["tls-fingerprint"];
      }
      delete proxy["tls-fingerprint"];
      if (proxy["underlying-proxy"]) {
        proxy["dialer-proxy"] = proxy["underlying-proxy"];
      }
      delete proxy["underlying-proxy"];
      if (isPresent2(proxy, "tls") && typeof proxy.tls !== "boolean") {
        delete proxy.tls;
      }
      if (proxy["test-url"]) {
        proxy["benchmark-url"] = proxy["test-url"];
        delete proxy["test-url"];
      }
      if (proxy["test-timeout"]) {
        proxy["benchmark-timeout"] = proxy["test-timeout"];
        delete proxy["test-timeout"];
      }
      if (Object.hasOwn(proxy, "ecn")) {
        const supportsEcn = ["hysteria", "hysteria2", "tuic", "juicity"].includes(
          proxy.type
        ) || proxy.type === "masque" && (!proxy.network || proxy.network === "h3");
        const enabled = [true, "true", "on"].includes(proxy.ecn);
        const disabled = [false, "false", "off"].includes(
          proxy.ecn
        );
        if (supportsEcn && (enabled || disabled)) {
          proxy.ecn = enabled;
        } else {
          delete proxy.ecn;
        }
      }
      delete proxy.subName;
      delete proxy.collectionName;
      delete proxy.id;
      delete proxy.resolved;
      delete proxy["no-resolve"];
      delete proxy["ip-cidr"];
      delete proxy["ipv6-cidr"];
      if (type2 !== "internal") {
        for (const key in proxy) {
          if (proxy[key] == null || /^_/i.test(key)) {
            delete proxy[key];
          }
        }
        deleteHttpUpgradeEarlyDataMetadata(
          proxy[`${proxy.network}-opts`]
        );
      }
      if (["grpc"].includes(proxy.network) && proxy[`${proxy.network}-opts`]) {
        delete proxy[`${proxy.network}-opts`]["_grpc-type"];
        delete proxy[`${proxy.network}-opts`]["_grpc-authority"];
      }
      return proxy;
    });
    return produceProxyListOutput(list, type2, opts, { preserveEcn: true });
  };
  return { type, produce: produce2 };
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/loon.js
var import_buffer5 = __toESM(require_buffer());
import _6 from "lodash";

// src/vendors/Sub-Store/backend/src/core/proxy-utils/mieru-traffic-pattern.js
var import_buffer4 = __toESM(require_buffer());
var twoVarintFields = { 1: "varint", 2: "varint" };
var trafficPatternFields = {
  ...twoVarintFields,
  3: twoVarintFields,
  // TCPFragment
  4: { ...twoVarintFields, 3: "varint", 4: "varint", 5: "string" },
  // NoncePattern
  5: twoVarintFields,
  // PaddingPattern
  6: twoVarintFields
  // LowEntropyPattern
};
function invalidProtobuf(detail) {
  return new Error(`Invalid Loon Mieru traffic-pattern Protobuf: ${detail}`);
}
function validateMessage(bytes, fields) {
  let offset = 0;
  const groups = [];
  function readVarint() {
    let value = 0;
    for (let index = 0; index < 10 && offset < bytes.length; index++) {
      const byte = bytes[offset++];
      if (index === 9 && byte > 1) break;
      value += (byte & 127) * 2 ** (index * 7);
      if (byte < 128) return value;
    }
    throw invalidProtobuf("truncated or overflowing varint");
  }
  while (offset < bytes.length) {
    const tag = readVarint();
    if (tag < 8 || tag > 4294967295) {
      throw invalidProtobuf("invalid field number");
    }
    const fieldNumber = tag >>> 3;
    const wireType = tag & 7;
    const field = groups.length ? void 0 : fields[fieldNumber];
    if (field !== void 0 && wireType !== (field === "varint" ? 0 : 2)) {
      throw invalidProtobuf(
        `unexpected wire type for field ${fieldNumber}`
      );
    }
    switch (wireType) {
      case 0:
        readVarint();
        break;
      case 1:
        offset += 8;
        break;
      case 2: {
        const length = readVarint();
        const end = offset + length;
        if (end > bytes.length) {
          throw invalidProtobuf("truncated length-delimited field");
        }
        if (field !== void 0) {
          const value = bytes.subarray(offset, end);
          if (field === "string") {
            const text = value.toString("utf8");
            if (!value.equals(import_buffer4.Buffer.from(text, "utf8"))) {
              throw invalidProtobuf("invalid UTF-8 string");
            }
          } else {
            validateMessage(value, field);
          }
        }
        offset = end;
        break;
      }
      case 3:
        groups.push(fieldNumber);
        break;
      case 4:
        if (groups.pop() !== fieldNumber) {
          throw invalidProtobuf("mismatched end group");
        }
        break;
      case 5:
        offset += 4;
        break;
      default:
        throw invalidProtobuf("invalid wire type");
    }
    if (offset > bytes.length) {
      throw invalidProtobuf("truncated fixed-width field");
    }
  }
  if (groups.length) throw invalidProtobuf("unterminated group");
}
function validateMieruTrafficPattern(value) {
  const bytes = typeof value === "string" ? import_buffer4.Buffer.from(value, "base64") : void 0;
  if (!bytes || bytes.toString("base64") !== value) {
    throw new Error("Loon Mieru traffic-pattern must be standard Base64");
  }
  validateMessage(bytes, trafficPatternFields);
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/loon.js
var targetPlatform3 = "Loon";
var ipVersions3 = {
  dual: "dual",
  ipv4: "v4-only",
  ipv6: "v6-only",
  "ipv4-prefer": "prefer-v4",
  "ipv6-prefer": "prefer-v6"
};
function Loon_Producer() {
  const produce2 = (proxy, type, opts = {}) => {
    if (["ws"].includes(proxy.network) && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
      throw new Error(
        `Platform ${targetPlatform3} does not support network ${proxy.network} with http upgrade`
      );
    }
    switch (proxy.type) {
      case "ss":
        return shadowsocks2(proxy);
      case "ssr":
        return shadowsocksr(proxy);
      case "snell":
        return snell2(proxy);
      case "trojan":
        return trojan2(proxy);
      case "vmess":
        return vmess(proxy, opts["include-unsupported-proxy"]);
      case "vless":
        return vless(proxy, opts["include-unsupported-proxy"]);
      case "http":
        return http2(proxy);
      case "socks5":
        return socks52(proxy);
      case "wireguard":
        return wireguard2(proxy);
      case "tailscale":
        return tailscale(proxy);
      case "hysteria2":
        return hysteria22(proxy);
      case "mieru":
        return mieru(proxy);
    }
    if (proxy.type === "anytls") {
      if (proxy.network && !["tcp"].includes(proxy.network)) {
        throw new Error(
          `Platform ${targetPlatform3} does not support proxy type ${proxy.type} with network ${proxy.network}`
        );
      }
      return anytls2(proxy);
    }
    throw new Error(
      `Platform ${targetPlatform3} does not support proxy type: ${proxy.type}`
    );
  };
  return {
    produce: (proxy, type, opts = {}) => {
      let result = produce2(proxy, type, opts);
      const interfaceName = getIfNotBlank(
        proxy.interface ?? proxy["interface-name"]
      )?.trim();
      if (interfaceName) {
        result += `,interface=${formatLoonValue(interfaceName)}`;
      }
      const allowOther = proxy["allow-other-interface"];
      if ([true, false, "true", "false"].includes(allowOther)) {
        result += `,allow-other-interface=${allowOther}`;
      }
      const serverDns = proxy["server-dns"];
      return Array.isArray(serverDns) && serverDns.length > 0 ? `${result},server-dns="${serverDns.join(",")}"` : result;
    }
  };
}
function appendTlsProfile(result, proxy) {
  const tlsProfile = getLoonTlsProfile(proxy);
  if (tlsProfile) result.append(`,tls-profile=${tlsProfile}`);
}
function appendAlpn2(result, proxy) {
  const alpn = getLoonAlpn(proxy);
  if (alpn) result.append(`,alpn="${alpn}"`);
}
function formatLoonValue(value, quoted = false) {
  const text = String(value);
  if (/["\r\n]/.test(text)) {
    throw new Error("Unsupported characters in Loon option");
  }
  return quoted || !text || /[,\s]/.test(text) ? `"${text}"` : text;
}
function appendGrpc(result, proxy) {
  const alpn = getLoonAlpn(proxy);
  const { tls, maxStreams } = getLoonGrpcSettings(proxy, alpn);
  const grpc = proxy["grpc-opts"];
  result.append(",transport=grpc");
  for (const [key, value] of [
    ["grpc-service-name", grpc?.["grpc-service-name"]],
    ["grpc-mode", grpc?.["_grpc-type"]],
    ["grpc-mux-max-streams", maxStreams],
    ["host", grpc?.["_grpc-authority"]]
  ]) {
    if (value != null) result.append(`,${key}=${formatLoonValue(value)}`);
  }
  result.append(`,over-tls=${tls}`);
  if (alpn) result.append(`,alpn="${alpn}"`);
}
function appendXhttp(result, proxy) {
  const xhttp = proxy["xhttp-opts"];
  const download = xhttp?.["download-settings"];
  if (download?.plugin || download?.["shadow-tls-opts"]) {
    throw new Error("Loon XHTTP download-settings do not support plugins");
  }
  const { protocols, httpVersion } = getLoonXhttpAlpnSettings(proxy);
  const downloadAlpn = download && getLoonXhttpAlpnSettings(download, true);
  validateLoonXhttpXmux(xhttp, httpVersion, downloadAlpn?.httpVersion);
  let options = xhttp;
  if (download) {
    const server = getIfNotBlank(download.server) ?? getIfNotBlank(proxy.server);
    if (server == null) {
      throw new Error(
        "Loon xhttp-download-server requires a server address"
      );
    }
    const port = normalizeXhttpIntegerValue(download.port ?? proxy.port);
    if (port == null || port < 1 || port > 65535) {
      throw new Error(
        "Loon xhttp-download-port must be an integer from 1 to 65535"
      );
    }
    const reality = download["reality-opts"];
    const hasReality = Boolean(getIfNotBlank(reality?.["public-key"]));
    if (reality && !hasReality) {
      throw new Error(
        "Loon XHTTP download REALITY requires a non-blank public-key"
      );
    }
    if (hasReality && [false, "false"].includes(download.tls)) {
      throw new Error(
        "Loon XHTTP download REALITY conflicts with xhttp-download-over-tls=false"
      );
    }
    const fingerprint = download.fingerprint ?? download["tls-fingerprint"];
    const pubkeyFingerprint = download["tls-pubkey-sha256"];
    const skipCertVerify = download["skip-cert-verify"];
    if (hasReality && (fingerprint || pubkeyFingerprint || [true, "true"].includes(skipCertVerify))) {
      throw new Error(
        "Loon XHTTP download REALITY conflicts with skip-cert-verify=true or TLS certificate fingerprints"
      );
    }
    options = {
      ...xhttp,
      "download-settings": {
        ...download,
        server: server.trim(),
        port,
        host: getXhttpHost(download),
        alpn: downloadAlpn.protocols.join(",") || void 0,
        servername: download.servername ?? download.sni,
        fingerprint: hasReality ? void 0 : fingerprint,
        "tls-pubkey-sha256": hasReality ? void 0 : pubkeyFingerprint,
        "skip-cert-verify": hasReality ? void 0 : skipCertVerify,
        _loon_tls_profile: getLoonTlsProfile(download)
      }
    };
  }
  result.append(",transport=xhttp");
  for (const [key, value] of [
    ["path", xhttp?.path],
    ["host", getXhttpHost(xhttp)]
  ]) {
    if (value != null) result.append(`,${key}=${formatLoonValue(value)}`);
  }
  if (protocols.length) result.append(`,alpn="${protocols.join(",")}"`);
  for (const [key, field] of Object.entries(LOON_XHTTP_FIELDS)) {
    const value = _6.get(options, field);
    if (value == null) continue;
    const formatted = formatLoonValue(value, key === "download-alpn");
    result.append(`,xhttp-${key}=${formatted}`);
  }
  for (const [option, headers] of [
    ["xhttp-header", xhttp?.headers],
    ["xhttp-download-header", download?.headers]
  ]) {
    if (!isPlainObject(headers)) continue;
    for (const [key, value] of Object.entries(headers)) {
      if (/^host$/i.test(key) || value == null) continue;
      result.append(
        `,${option}=${formatLoonValue(`${key}: ${value}`, true)}`
      );
    }
  }
}
function getXhttpHost(opts) {
  if (opts?.host != null) return opts.host;
  if (isPlainObject(opts?.headers)) {
    return Object.entries(opts.headers).find(
      ([key]) => /^host$/i.test(key)
    )?.[1];
  }
}
function getLoonShadowTLSAlpn(proxy) {
  const values = proxy?.["plugin-opts"]?.alpn ?? proxy?.alpn;
  const normalized = Array.isArray(values) ? values : `${values || ""}`.split(",");
  return normalized.map((item) => `${item}`.trim()).filter((item) => item !== "").join(",");
}
function appendShadowTLS2(result, proxy) {
  if (proxy.plugin !== "shadow-tls" || !proxy["plugin-opts"]) return;
  const password = proxy["plugin-opts"].password;
  const host = proxy["plugin-opts"].host;
  const version = proxy["plugin-opts"].version;
  if (!password) return;
  result.append(`,shadow-tls-password=${password}`);
  if (host) result.append(`,shadow-tls-sni=${host}`);
  if (version) {
    if (version < 2) {
      throw new Error(`shadow-tls version ${version} is not supported`);
    }
    result.append(`,shadow-tls-version=${version}`);
  }
  appendTlsProfile(result, proxy);
  const alpn = getLoonShadowTLSAlpn(proxy);
  if (alpn) result.append(`,alpn="${alpn}"`);
  result.appendIfPresent(`,udp-port=${proxy["udp-port"]}`, "udp-port");
}
function appendReality(result, proxy) {
  result.appendIfPresent(`,sni=${proxy.sni}`, "sni");
  result.appendIfPresent(
    `,public-key="${proxy["reality-opts"]["public-key"]}"`,
    "reality-opts.public-key"
  );
  result.appendIfPresent(
    `,short-id=${proxy["reality-opts"]["short-id"]}`,
    "reality-opts.short-id"
  );
}
function getLoonAlpn(proxy) {
  const values = Array.isArray(proxy.alpn) ? proxy.alpn : `${proxy.alpn || ""}`.split(",");
  return values.map((item) => `${item}`.trim()).filter((item) => item !== "").join(",");
}
function getLoonTlsProfile(proxy) {
  const tlsProfile = `${proxy._loon_tls_profile || ""}`.trim();
  if ([
    "global",
    "default",
    "safari-ios18",
    "safari-ios-26",
    "chrome",
    "chrome147"
  ].includes(tlsProfile)) {
    return tlsProfile;
  }
  const fingerprint = `${proxy["client-fingerprint"] || ""}`.trim();
  if (proxy["reality-opts"]?.["support-x25519mlkem768"]) {
    return ["safari", "ios"].includes(fingerprint) ? "safari-ios-26" : "chrome147";
  }
  switch (fingerprint) {
    case "chrome":
      return "chrome";
    case "safari":
    case "ios":
      return "safari-ios18";
  }
}
function shadowsocks2(proxy) {
  const result = new Result(proxy);
  if (![
    "rc4",
    "rc4-md5",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "bf-cfb",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm"
  ].includes(proxy.cipher)) {
    throw new Error(`cipher ${proxy.cipher} is not supported`);
  }
  result.append(
    `${proxy.name}=shadowsocks,${proxy.server},${proxy.port},${proxy.cipher},"${proxy.password}"`
  );
  if (isPresent2(proxy, "plugin")) {
    if (proxy.plugin === "obfs") {
      result.append(`,obfs-name=${proxy["plugin-opts"].mode}`);
      result.appendIfPresent(
        `,obfs-host=${proxy["plugin-opts"].host}`,
        "plugin-opts.host"
      );
      result.appendIfPresent(
        `,obfs-uri=${proxy["plugin-opts"].path}`,
        "plugin-opts.path"
      );
    } else if (!["shadow-tls"].includes(proxy.plugin)) {
      throw new Error(`plugin ${proxy.plugin} is not supported`);
    }
  }
  appendShadowTLS2(result, proxy);
  if (proxy["udp-over-tcp"]) {
    if (proxy["udp-over-tcp-version"] === 2) {
      if (proxy.plugin === "obfs") {
        app_default.error(
          `Platform ${targetPlatform3} shadowsocks udp-over-tcp does not support obfs`
        );
      } else {
        result.append(`,udp-over-tcp=true`);
      }
    } else {
      app_default.error(
        `Platform ${targetPlatform3} shadowsocks only supports udp-over-tcp-version 2`
      );
    }
  }
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function shadowsocksr(proxy) {
  const result = new Result(proxy);
  result.append(
    `${proxy.name}=shadowsocksr,${proxy.server},${proxy.port},${proxy.cipher},"${proxy.password}"`
  );
  result.append(`,protocol=${proxy.protocol}`);
  result.appendIfPresent(
    `,protocol-param=${proxy["protocol-param"]}`,
    "protocol-param"
  );
  result.appendIfPresent(`,obfs=${proxy.obfs}`, "obfs");
  result.appendIfPresent(`,obfs-param=${proxy["obfs-param"]}`, "obfs-param");
  appendShadowTLS2(result, proxy);
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function snell2(proxy) {
  const version = Number(proxy.version);
  if (![4, 5].includes(version)) {
    throw new Error(
      `Loon does not support Snell version ${proxy.version ?? 1}`
    );
  }
  if (proxy.psk == null || proxy.psk === "") {
    throw new Error("Missing Snell PSK");
  }
  const obfs = proxy["obfs-opts"];
  if (proxy.plugin || obfs?.mode && !["none", "http"].includes(obfs.mode)) {
    throw new Error("Loon Snell only supports HTTP obfs");
  }
  const result = new Result(proxy);
  result.append(
    `${proxy.name}=snell,${proxy.server},${proxy.port},${formatLoonValue(
      proxy.psk,
      true
    )},version=${version}`
  );
  if (obfs?.mode === "http") {
    result.append(",obfs=http");
    if (obfs.host != null)
      result.append(`,obfs-host=${formatLoonValue(obfs.host)}`);
    if (obfs.path != null)
      result.append(`,obfs-uri=${formatLoonValue(obfs.path)}`);
  }
  result.appendIfPresent(`,udp=${proxy.udp}`, "udp");
  const blockQuic = proxy["block-quic"];
  if (blockQuic === "on" || blockQuic === "off") {
    result.append(`,block-quic=${blockQuic === "on"}`);
  }
  const ipVersion = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ipVersion}`, "ip-version");
  return result.toString();
}
function trojan2(proxy) {
  const isReality = !!proxy["reality-opts"];
  const isGrpc = proxy.network === "grpc";
  const isXhttp = proxy.network === "xhttp";
  const result = new Result(proxy);
  result.append(
    `${proxy.name}=trojan,${proxy.server},${proxy.port},"${proxy.password}"`
  );
  if (proxy.network === "tcp") {
    delete proxy.network;
  }
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      result.append(`,transport=ws`);
      result.appendIfPresent(
        `,path=${proxy["ws-opts"]?.path}`,
        "ws-opts.path"
      );
      result.appendIfPresent(
        `,host=${proxy["ws-opts"]?.headers?.Host}`,
        "ws-opts.headers.Host"
      );
    } else if (isGrpc) {
      appendGrpc(result, proxy);
    } else if (isXhttp) {
      appendXhttp(result, proxy);
    } else {
      throw new Error(`network ${proxy.network} is unsupported`);
    }
  }
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  appendTlsProfile(result, proxy);
  if (!isGrpc && !isXhttp) appendAlpn2(result, proxy);
  if (isReality) {
    appendReality(result, proxy);
  } else {
    result.appendIfPresent(
      `,${isGrpc || isXhttp ? "sni" : "tls-name"}=${proxy.sni}`,
      "sni"
    );
    result.appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    result.appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
  }
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function anytls2(proxy) {
  const isReality = !!proxy["reality-opts"];
  const result = new Result(proxy);
  result.append(
    `${proxy.name}=anytls,${proxy.server},${proxy.port},"${proxy.password}"`
  );
  for (const key of [
    // 'idle-session-check-interval',
    "idle-session-timeout",
    // 'min-idle-session',
    "max-stream-count"
  ]) {
    if (isPresent2(proxy, key) && Number.isInteger(proxy[key])) {
      result.append(`,${key}=${proxy[key]}`);
    }
  }
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  appendTlsProfile(result, proxy);
  appendAlpn2(result, proxy);
  if (isReality) {
    appendReality(result, proxy);
  } else {
    result.appendIfPresent(`,tls-name=${proxy.sni}`, "sni");
    result.appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    result.appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
  }
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function vmess(proxy) {
  const isReality = !!proxy["reality-opts"];
  const isGrpc = proxy.network === "grpc";
  const isXhttp = proxy.network === "xhttp";
  const security = formatLoonVmessSecurity(proxy.cipher);
  const result = new Result(proxy);
  result.append(
    `${proxy.name}=vmess,${proxy.server},${proxy.port},${security},"${proxy.uuid}"`
  );
  if (proxy.network === "tcp") {
    delete proxy.network;
  }
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      result.append(`,transport=ws`);
      result.appendIfPresent(
        `,path=${proxy["ws-opts"]?.path}`,
        "ws-opts.path"
      );
      result.appendIfPresent(
        `,host=${proxy["ws-opts"]?.headers?.Host}`,
        "ws-opts.headers.Host"
      );
    } else if (proxy.network === "http") {
      result.append(`,transport=http`);
      let httpPath = proxy["http-opts"]?.path;
      let httpHost = proxy["http-opts"]?.headers?.Host;
      result.appendIfPresent(
        `,path=${Array.isArray(httpPath) ? httpPath[0] : httpPath}`,
        "http-opts.path"
      );
      result.appendIfPresent(
        `,host=${Array.isArray(httpHost) ? httpHost[0] : httpHost}`,
        "http-opts.headers.Host"
      );
    } else if (isGrpc) {
      appendGrpc(result, proxy);
    } else if (isXhttp) {
      appendXhttp(result, proxy);
    } else {
      throw new Error(`network ${proxy.network} is unsupported`);
    }
  } else {
    result.append(`,transport=tcp`);
  }
  if (!isGrpc) result.appendIfPresent(`,over-tls=${proxy.tls}`, "tls");
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  if (proxy.tls || isReality) appendTlsProfile(result, proxy);
  if (!isGrpc && !isXhttp && (proxy.tls || isReality)) {
    appendAlpn2(result, proxy);
  }
  if (isReality) {
    appendReality(result, proxy);
  } else {
    result.appendIfPresent(
      `,${isGrpc || isXhttp ? "sni" : "tls-name"}=${proxy.sni}`,
      "sni"
    );
    result.appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    result.appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
  }
  let alterId = proxy.alterId;
  if (isPresent2(proxy, "aead")) alterId = proxy.aead ? 0 : 1;
  if (isGrpc || isXhttp) {
    if (Number(alterId ?? 0) !== 0) {
      throw new Error(`VMess ${isGrpc ? "gRPC" : "XHTTP"} requires AEAD`);
    }
    alterId = 0;
  }
  result.append(`,alterId=${alterId}`);
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function appendVlessEncryption(result, encryption) {
  if (!encryption || encryption === "none") return;
  const [method, mode, rtt, ...settings] = encryption.split(".");
  const paddingGroup = /^(-?\d+)-(-?\d+)-(-?\d+)$/;
  const keyIndex = settings.findIndex((part) => !paddingGroup.test(part));
  if (method !== "mlkem768x25519plus" || !["native", "xorpub", "random"].includes(mode) || !["0rtt", "1rtt"].includes(rtt) || !settings[keyIndex]) {
    throw new Error("Unsupported VLESS encryption format");
  }
  const padding = settings.slice(0, keyIndex);
  for (const [index, group] of padding.entries()) {
    const [, probability, min, max] = paddingGroup.exec(group).map(Number);
    if (index === 0 && (probability !== 100 || min < 35 || max < 35)) {
      throw new Error(
        "Loon VLESS encryption-padding first group requires probability 100 and lengths of at least 35"
      );
    }
    if (probability < 0 || probability > 100 || min < 0 || min > max || !Number.isSafeInteger(max)) {
      throw new Error(
        "Loon VLESS encryption-padding requires probabilities from 0 to 100 and ordered non-negative integer bounds"
      );
    }
  }
  const publicKeys = settings.slice(keyIndex).join(".");
  result.append(`,encryption-mode=${mode},encryption-rtt=${rtt}`);
  result.append(`,encryption-public-keys=${formatLoonValue(publicKeys)}`);
  if (padding.length) {
    result.append(
      `,encryption-padding=${formatLoonValue(padding.join("."))}`
    );
  }
}
function vless(proxy) {
  const isXtls = !!proxy.flow;
  const reality = proxy["reality-opts"];
  const isReality = Boolean(getIfNotBlank(reality?.["public-key"]));
  const isGrpc = proxy.network === "grpc";
  const isXhttp = proxy.network === "xhttp";
  const isTcp = (proxy.network ?? "tcp") === "tcp";
  const isSecure = isReality || [true, "true"].includes(proxy.tls);
  const encryptionEnabled = proxy.encryption && proxy.encryption !== "none";
  if (reality && !isReality) {
    throw new Error("Loon VLESS REALITY requires a non-blank public-key");
  }
  if (isXtls && !["xtls-rprx-vision", "xtls-rprx-vision-udp443"].includes(proxy.flow)) {
    throw new Error(`VLESS flow(${proxy.flow}) is not supported`);
  }
  if (isXtls && !encryptionEnabled && (!isTcp || !isSecure)) {
    throw new Error(
      "Loon VLESS Vision without encryption requires TCP with TLS or REALITY"
    );
  }
  const result = new Result(proxy);
  result.append(
    `${proxy.name}=vless,${proxy.server},${proxy.port},"${proxy.uuid}"`
  );
  if (proxy.network === "tcp") {
    delete proxy.network;
  }
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      result.append(`,transport=ws`);
      result.appendIfPresent(
        `,path=${proxy["ws-opts"]?.path}`,
        "ws-opts.path"
      );
      result.appendIfPresent(
        `,host=${proxy["ws-opts"]?.headers?.Host}`,
        "ws-opts.headers.Host"
      );
    } else if (proxy.network === "http") {
      result.append(`,transport=http`);
      let httpPath = proxy["http-opts"]?.path;
      let httpHost = proxy["http-opts"]?.headers?.Host;
      result.appendIfPresent(
        `,path=${Array.isArray(httpPath) ? httpPath[0] : httpPath}`,
        "http-opts.path"
      );
      result.appendIfPresent(
        `,host=${Array.isArray(httpHost) ? httpHost[0] : httpHost}`,
        "http-opts.headers.Host"
      );
    } else if (isGrpc) {
      appendGrpc(result, proxy);
    } else if (isXhttp) {
      appendXhttp(result, proxy);
    } else {
      throw new Error(`network ${proxy.network} is unsupported`);
    }
  } else {
    result.append(`,transport=tcp`);
  }
  if (!isGrpc) result.appendIfPresent(`,over-tls=${proxy.tls}`, "tls");
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  if (proxy.tls || isReality || isXtls) appendTlsProfile(result, proxy);
  if (!isGrpc && !isXhttp && (proxy.tls || isReality || isXtls)) {
    appendAlpn2(result, proxy);
  }
  appendVlessEncryption(result, proxy.encryption);
  if (isXtls) result.append(`,flow=${proxy.flow}`);
  if (isReality) {
    appendReality(result, proxy);
  } else {
    result.appendIfPresent(
      `,${isGrpc || isXhttp ? "sni" : "tls-name"}=${proxy.sni}`,
      "sni"
    );
    result.appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    result.appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
  }
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function http2(proxy) {
  const result = new Result(proxy);
  const type = proxy.tls ? "https" : "http";
  result.append(`${proxy.name}=${type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,${proxy.username}`, "username");
  result.appendIfPresent(`,"${proxy.password}"`, "password");
  result.appendIfPresent(`,sni=${proxy.sni}`, "sni");
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  if (proxy.tls) {
    appendTlsProfile(result, proxy);
    appendAlpn2(result, proxy);
  }
  result.appendIfPresent(`,tfo=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function socks52(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=socks5,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,${proxy.username}`, "username");
  result.appendIfPresent(`,"${proxy.password}"`, "password");
  result.appendIfPresent(`,over-tls=${proxy.tls}`, "tls");
  result.appendIfPresent(`,sni=${proxy.sni}`, "sni");
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  if (proxy.tls) {
    appendTlsProfile(result, proxy);
    appendAlpn2(result, proxy);
  }
  result.appendIfPresent(`,tfo=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}
function tailscale(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=tailscale`);
  let exitNode = proxy["exit-node"];
  if (exitNode === "auto:any") exitNode = "auto";
  if (exitNode === "") exitNode = "none";
  const stringOptions = {
    "control-url": proxy["control-url"],
    "auth-key": proxy["auth-key"],
    hostname: proxy.hostname,
    "exit-node": exitNode
  };
  for (const [key, value] of Object.entries(stringOptions)) {
    if (!value) continue;
    const quoted = key === "control-url" || key === "auth-key" || /[,\s]/.test(value);
    result.append(`,${key}=${quoted ? `"${value}"` : value}`);
  }
  for (const key of [
    "accept-routes",
    "accept-dns",
    "magic-dns",
    "path-mode",
    "mtu",
    "idle-session-timeout",
    "udp"
  ]) {
    result.appendIfPresent(`,${key}=${proxy[key]}`, key);
  }
  const ipVersion = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ipVersion}`, "ip-version");
  const blockQuic = proxy["block-quic"];
  if (blockQuic === "on" || blockQuic === "off") {
    result.append(`,block-quic=${blockQuic === "on"}`);
  }
  return result.toString();
}
function wireguard2(proxy) {
  if (Array.isArray(proxy.peers) && proxy.peers.length > 0) {
    proxy.server = proxy.peers[0].server;
    proxy.port = proxy.peers[0].port;
    proxy.ip = proxy.peers[0].ip;
    proxy.ipv6 = proxy.peers[0].ipv6;
    proxy["public-key"] = proxy.peers[0]["public-key"];
    proxy["preshared-key"] = proxy.peers[0]["pre-shared-key"];
    proxy["allowed-ips"] = proxy.peers[0]["allowed-ips"];
    proxy.reserved = proxy.peers[0].reserved;
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=wireguard`);
  result.appendIfPresent(`,interface-ip=${proxy.ip}`, "ip");
  result.appendIfPresent(`,interface-ipv6=${proxy.ipv6}`, "ipv6");
  result.appendIfPresent(
    `,private-key="${proxy["private-key"]}"`,
    "private-key"
  );
  result.appendIfPresent(`,mtu=${proxy.mtu}`, "mtu");
  if (proxy.dns) {
    if (Array.isArray(proxy.dns)) {
      proxy.dnsv6 = proxy.dns.find((i) => isIPv6(i));
      let dns = proxy.dns.find((i) => isIPv4(i));
      if (!dns) {
        dns = proxy.dns.find((i) => !isIPv4(i) && !isIPv6(i));
      }
      proxy.dns = dns;
    }
  }
  result.appendIfPresent(`,dns=${proxy.dns}`, "dns");
  result.appendIfPresent(`,dnsv6=${proxy.dnsv6}`, "dnsv6");
  result.appendIfPresent(
    `,keepalive=${proxy["persistent-keepalive"]}`,
    "persistent-keepalive"
  );
  result.appendIfPresent(`,keepalive=${proxy.keepalive}`, "keepalive");
  const allowedIps = Array.isArray(proxy["allowed-ips"]) ? proxy["allowed-ips"].join(",") : proxy["allowed-ips"];
  let reserved = Array.isArray(proxy.reserved) ? proxy.reserved.join(",") : proxy.reserved;
  if (reserved) {
    reserved = `,reserved=[${reserved}]`;
  }
  let presharedKey = proxy["preshared-key"] ?? proxy["pre-shared-key"];
  if (presharedKey) {
    presharedKey = `,preshared-key="${presharedKey}"`;
  }
  result.append(
    `,peers=[{public-key="${proxy["public-key"]}",allowed-ips="${allowedIps ?? "0.0.0.0/0,::/0"}",endpoint=${proxy.server}:${proxy.port}${reserved ?? ""}${presharedKey ?? ""}}]`
  );
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  return result.toString();
}
function mieru(proxy) {
  if (proxy.transport && String(proxy.transport).toUpperCase() !== "TCP") {
    throw new Error("Loon Mieru requires TCP transport");
  }
  if (proxy.tls || proxy["reality-opts"]) {
    throw new Error("Loon Mieru does not support TLS or REALITY");
  }
  const server = getIfNotBlank(proxy.server)?.trim();
  if (!server) throw new Error("Loon Mieru requires a server");
  const portText = String(proxy.port ?? "").trim();
  const port = Number(portText);
  if (!/^\d+$/.test(portText) || port < 1 || port > 65535) {
    throw new Error("Loon Mieru port must be an integer from 1 to 65535");
  }
  const credentials = [proxy.username, proxy.password].map(
    (value) => String(value ?? "")
  );
  if (credentials.some(
    (value) => !value || import_buffer5.Buffer.byteLength(value, "utf8") > 64
  )) {
    throw new Error(
      "Loon Mieru username and password must each be 1-64 UTF-8 bytes"
    );
  }
  const result = new Result(proxy);
  const address = isIPv6(server) ? `[${server}]` : server;
  const [username, password] = credentials.map(
    (value) => formatLoonValue(value, true)
  );
  result.append(
    `${proxy.name}=mieru,${address},${port},${username},${password}`
  );
  if (proxy.udp) result.append(",udp=true");
  const blockQuic = proxy["block-quic"];
  if (["on", "off", true, false].includes(blockQuic)) {
    result.append(
      `,block-quic=${blockQuic === "on" || blockQuic === true}`
    );
  }
  const trafficPattern = proxy["traffic-pattern"];
  if (trafficPattern != null && trafficPattern !== "") {
    validateMieruTrafficPattern(trafficPattern);
    result.append(`,traffic-pattern=${trafficPattern}`);
  }
  const ipVersion = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ipVersion}`, "ip-version");
  return result.toString();
}
function hysteria22(proxy) {
  const obfs = proxy.obfs;
  const obfsPassword = proxy["obfs-password"];
  if (obfs === "gecko" && !obfsPassword) {
    throw new Error("Loon Hysteria 2 Gecko requires obfs-password");
  }
  if (obfsPassword && !["salamander", "gecko"].includes(obfs)) {
    throw new Error(
      "Loon Hysteria 2 only supports Salamander and Gecko obfuscation"
    );
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=Hysteria2,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,"${proxy.password}"`, "password");
  if (isPresent2(proxy, "ports") && `${proxy.ports}`.trim().length > 0) {
    result.append(`,server-ports="${proxy.ports}"`);
  }
  if (isPresent2(proxy, "hop-interval") && `${proxy["hop-interval"]}`.trim().length > 0) {
    result.append(`,hop-interval=${proxy["hop-interval"]}`);
  }
  result.appendIfPresent(`,tls-name=${proxy.sni}`, "sni");
  result.appendIfPresent(
    `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
    "tls-fingerprint"
  );
  result.appendIfPresent(
    `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
    "tls-pubkey-sha256"
  );
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
  appendTlsProfile(result, proxy);
  appendAlpn2(result, proxy);
  if (obfsPassword) {
    const password = String(obfsPassword);
    if (obfs === "gecko" && /["\p{Cc}\u2028\u2029]/u.test(password)) {
      const encoded = import_buffer5.Buffer.from(password, "utf8").toString("base64");
      result.append(`,gecko-password-base64=${encoded}`);
    } else {
      const formatted = formatLoonValue(password, obfs === "gecko");
      result.append(`,${obfs}-password=${formatted}`);
    }
  }
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  if (proxy["block-quic"] === "on") {
    result.append(",block-quic=true");
  } else if (proxy["block-quic"] === "off") {
    result.append(",block-quic=false");
  }
  if (proxy.udp) {
    result.append(`,udp=true`);
  }
  result.appendIfPresent(
    `,download-bandwidth=${`${proxy["down"]}`.match(/\d+/)?.[0] || 0}`,
    "down"
  );
  if ([true, "true", "on"].includes(proxy.ecn)) {
    result.append(",ecn=true");
  } else if ([false, "false", "off"].includes(proxy.ecn)) {
    result.append(",ecn=false");
  }
  const ip_version = ipVersions3[proxy["ip-version"]] || proxy["ip-version"];
  result.appendIfPresent(`,ip-mode=${ip_version}`, "ip-version");
  return result.toString();
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/uri.js
import { Base64 as Base644 } from "js-base64";
function toStringHeaderMap(headers, { excludeHost = false } = {}) {
  if (!isPlainObject(headers)) {
    return void 0;
  }
  const parsedHeaders = {};
  for (const [key, value] of Object.entries(headers)) {
    if (typeof value !== "string") {
      continue;
    }
    if (excludeHost && /^host$/i.test(key)) {
      continue;
    }
    parsedHeaders[key] = value;
  }
  return Object.keys(parsedHeaders).length > 0 ? parsedHeaders : void 0;
}
function getHttpUpgradeEarlyData(transportOpts, path) {
  const httpUpgradeEd = getSafeEarlyDataValue(
    transportOpts?.["_v2ray-http-upgrade-ed"]
  );
  if (httpUpgradeEd !== "") return httpUpgradeEd;
  const pathEd = getSafeEarlyDataValue(
    extractPathQueryParam(path || "/", "ed").value
  );
  return pathEd !== "" ? pathEd : 2560;
}
function setHttpUpgradeEarlyDataPath(path, transportOpts) {
  if (!transportOpts?.["v2ray-http-upgrade-fast-open"]) {
    return path;
  }
  return setPathQueryParam(
    path || "/",
    "ed",
    getHttpUpgradeEarlyData(transportOpts, path)
  );
}
function setWebSocketEarlyDataPath(path, transportOpts) {
  const earlyDataValue = transportOpts?.["max-early-data"];
  const earlyData = getSafeEarlyDataValue(earlyDataValue);
  if (earlyData === "") {
    if (earlyDataValue != null && `${earlyDataValue}` !== "") {
      return path == null ? path : extractPathQueryParam(path, "ed").path;
    }
    return path;
  }
  const earlyDataHeaderName = transportOpts?.["early-data-header-name"];
  if (earlyDataHeaderName && earlyDataHeaderName !== "Sec-WebSocket-Protocol") {
    return path == null ? path : extractPathQueryParam(path, "ed").path;
  }
  return setPathQueryParam(path || "/", "ed", earlyData);
}
function getSafeEarlyDataValue(value) {
  if (value == null || `${value}` === "") return "";
  return parseSafeIntegerValue(value) == null ? "" : `${value}`;
}
function parseIntegerLikeValue(value) {
  return normalizeXhttpIntegerValue(value);
}
function getSerializableXhttpRangeValue(value) {
  return normalizeXhttpNonNegativeRange(value);
}
function warnEchDefaultDns({
  defaultDns,
  dnsFieldPath,
  echOptsPath,
  proxyName,
  queryServerName
}) {
  const proxyLabel = proxyName || "\u672A\u547D\u540D\u8282\u70B9";
  app_default.warn(
    `URI ECH: \u8282\u70B9 "${proxyLabel}" \u7684 ${echOptsPath} \u5DF2\u5F00\u542F\u4E14\u8BBE\u7F6E query-server-name="${queryServerName}", \u4F46\u672A\u8BBE\u7F6E ${dnsFieldPath}; \u5DF2\u4F7F\u7528\u9ED8\u8BA4 DNS ${defaultDns}. \u5982\u9700\u81EA\u5B9A\u4E49, \u8BF7\u8BBE\u7F6E ${dnsFieldPath}.`
  );
}
function getTransportHost(network, transportOpts = {}) {
  if (network === "h2") {
    return transportOpts.host ?? transportOpts.headers?.host ?? transportOpts.headers?.Host;
  }
  if (network === "xhttp") {
    return transportOpts.host ?? transportOpts.headers?.Host ?? transportOpts.headers?.host;
  }
  return transportOpts.headers?.Host ?? transportOpts.headers?.host ?? transportOpts.host;
}
function mapReuseSettingsToXmux(reuseSettings) {
  if (!isPlainObject(reuseSettings)) {
    return void 0;
  }
  const xmux = {};
  const reuseFieldMap = {
    "max-connections": "maxConnections",
    "max-concurrency": "maxConcurrency",
    "c-max-reuse-times": "cMaxReuseTimes",
    "h-max-request-times": "hMaxRequestTimes",
    "h-max-reusable-secs": "hMaxReusableSecs"
  };
  for (const [sourceKey, targetKey] of Object.entries(reuseFieldMap)) {
    const normalizedValue = normalizeXhttpNonNegativeRange(
      reuseSettings[sourceKey]
    );
    if (normalizedValue != null) {
      xmux[targetKey] = typeof normalizedValue === "number" ? `${normalizedValue}` : normalizedValue;
    }
  }
  const hKeepAlivePeriod = parseIntegerLikeValue(
    reuseSettings["h-keep-alive-period"]
  );
  if (hKeepAlivePeriod != null) {
    xmux.hKeepAlivePeriod = hKeepAlivePeriod;
  }
  return Object.keys(xmux).length > 0 ? xmux : void 0;
}
function applyStructuredXhttpExtraFields(target, xhttpOpts, { excludeHostHeader = true, xmuxTarget = "root" } = {}) {
  if (!isPlainObject(target) || !isPlainObject(xhttpOpts)) {
    return;
  }
  const headers = toStringHeaderMap(xhttpOpts.headers, {
    excludeHost: excludeHostHeader
  });
  if (headers) {
    target.headers = headers;
  }
  if (xhttpOpts["no-grpc-header"] === true) {
    target.noGRPCHeader = true;
  }
  if (xhttpOpts["x-padding-bytes"]) {
    target.xPaddingBytes = xhttpOpts["x-padding-bytes"];
  }
  if (xhttpOpts["x-padding-obfs-mode"] === true) {
    target.xPaddingObfsMode = true;
  }
  if (xhttpOpts["x-padding-key"]) {
    target.xPaddingKey = xhttpOpts["x-padding-key"];
  }
  if (xhttpOpts["x-padding-header"]) {
    target.xPaddingHeader = xhttpOpts["x-padding-header"];
  }
  if (xhttpOpts["x-padding-placement"]) {
    target.xPaddingPlacement = xhttpOpts["x-padding-placement"];
  }
  if (xhttpOpts["x-padding-method"]) {
    target.xPaddingMethod = xhttpOpts["x-padding-method"];
  }
  if (xhttpOpts["uplink-http-method"]) {
    target.uplinkHTTPMethod = xhttpOpts["uplink-http-method"];
  }
  if (xhttpOpts["session-placement"]) {
    target.sessionIDPlacement = xhttpOpts["session-placement"];
  }
  if (xhttpOpts["session-key"]) {
    target.sessionIDKey = xhttpOpts["session-key"];
  }
  if (typeof xhttpOpts["session-table"] === "string") {
    target.sessionIDTable = xhttpOpts["session-table"];
  }
  if (xhttpOpts["session-length"] != null) {
    const sessionIDLength = normalizeXhttpStrictPositiveRangeValue(
      xhttpOpts["session-length"]
    );
    if (sessionIDLength != null) {
      target.sessionIDLength = sessionIDLength;
    }
  }
  if (xhttpOpts["seq-placement"]) {
    target.seqPlacement = xhttpOpts["seq-placement"];
  }
  if (xhttpOpts["seq-key"]) {
    target.seqKey = xhttpOpts["seq-key"];
  }
  if (xhttpOpts["uplink-data-placement"]) {
    target.uplinkDataPlacement = xhttpOpts["uplink-data-placement"];
  }
  if (xhttpOpts["uplink-data-key"]) {
    target.uplinkDataKey = xhttpOpts["uplink-data-key"];
  }
  const uplinkChunkSize = getSerializableXhttpRangeValue(
    xhttpOpts["uplink-chunk-size"]
  );
  if (uplinkChunkSize != null) {
    target.uplinkChunkSize = uplinkChunkSize;
  }
  if (xhttpOpts["sc-max-each-post-bytes"] != null) {
    const scMaxEachPostBytes = normalizeXhttpStrictPositiveRangeValue(
      xhttpOpts["sc-max-each-post-bytes"]
    );
    if (scMaxEachPostBytes != null) {
      target.scMaxEachPostBytes = scMaxEachPostBytes;
    }
  }
  if (xhttpOpts["sc-min-posts-interval-ms"] != null) {
    const scMinPostsIntervalMs = normalizeXhttpPositiveRange(
      xhttpOpts["sc-min-posts-interval-ms"]
    );
    if (scMinPostsIntervalMs != null) {
      target.scMinPostsIntervalMs = scMinPostsIntervalMs;
    }
  }
  const receiveWindow = normalizeXhttpReceiveWindow(
    xhttpOpts["max-receive-buffer-per-stream"]
  );
  if (receiveWindow != null) {
    target.maxReceiveBufferPerStream = receiveWindow;
  }
  const xmux = mapReuseSettingsToXmux(xhttpOpts["reuse-settings"]);
  if (xmux) {
    if (xmuxTarget === "extra") {
      target.extra = {
        ...isPlainObject(target.extra) ? target.extra : {},
        xmux
      };
    } else {
      target.xmux = xmux;
    }
  }
}
function buildXhttpDownloadSettings(downloadSettings, outerXhttpOpts = {}, proxy = {}) {
  if (!isPlainObject(downloadSettings)) {
    return void 0;
  }
  const explicitNetwork = typeof downloadSettings.network === "string" ? downloadSettings.network.toLowerCase() : "";
  const normalizedNetwork = explicitNetwork === "xhttp" || explicitNetwork === "splithttp" ? "xhttp" : void 0;
  const result = {};
  if (downloadSettings.server) {
    result.address = downloadSettings.server;
  }
  const parsedPort = normalizeXhttpIntegerValue(downloadSettings.port, {
    allowNegative: false
  });
  if (parsedPort != null) {
    result.port = parsedPort;
  }
  const realityOpts = isPlainObject(downloadSettings["reality-opts"]) ? downloadSettings["reality-opts"] : void 0;
  if (realityOpts) {
    result.security = "reality";
  } else if (downloadSettings.tls) {
    result.security = "tls";
  }
  const tlsSettings = {};
  if (downloadSettings.servername) {
    tlsSettings.serverName = downloadSettings.servername;
  }
  if (downloadSettings["client-fingerprint"]) {
    tlsSettings.fingerprint = downloadSettings["client-fingerprint"];
  }
  if (downloadSettings["skip-cert-verify"]) {
    tlsSettings.allowInsecure = true;
  }
  if (downloadSettings.alpn) {
    tlsSettings.alpn = Array.isArray(downloadSettings.alpn) ? downloadSettings.alpn : [downloadSettings.alpn];
  }
  const echFields = buildXrayEchFieldsFromMihomo(
    downloadSettings["ech-opts"],
    void 0,
    {
      dnsFieldPath: "xhttp-opts.download-settings.ech-opts._dns",
      warnDefaultDns: (context) => warnEchDefaultDns({
        ...context,
        echOptsPath: "xhttp-opts.download-settings.ech-opts",
        proxyName: proxy.name
      })
    }
  );
  if (echFields.echConfigList) {
    tlsSettings.echConfigList = echFields.echConfigList;
  }
  if (echFields.echForceQuery) {
    tlsSettings.echForceQuery = echFields.echForceQuery;
  }
  if (echFields.echSockopt) {
    tlsSettings.echSockopt = cloneXhttpExtraValue(echFields.echSockopt);
  }
  if (Object.keys(tlsSettings).length > 0) {
    result.tlsSettings = tlsSettings;
  }
  if (realityOpts) {
    const realitySettings = {};
    if (downloadSettings.servername) {
      realitySettings.serverName = downloadSettings.servername;
    }
    if (downloadSettings["client-fingerprint"]) {
      realitySettings.fingerprint = downloadSettings["client-fingerprint"];
    }
    if (realityOpts["public-key"]) {
      realitySettings.publicKey = realityOpts["public-key"];
    }
    if (realityOpts["short-id"]) {
      realitySettings.shortId = realityOpts["short-id"];
    }
    if (Object.keys(realitySettings).length > 0) {
      result.realitySettings = realitySettings;
    }
  }
  const xhttpSettings = {};
  const dsPath = downloadSettings.path ?? outerXhttpOpts.path;
  if (dsPath) {
    xhttpSettings.path = dsPath;
  }
  const downloadHost = getTransportHost("xhttp", downloadSettings) ?? getTransportHost("xhttp", outerXhttpOpts);
  if (downloadHost) {
    xhttpSettings.host = downloadHost;
  }
  const mode = downloadSettings.mode ?? outerXhttpOpts.mode;
  if (mode) {
    xhttpSettings.mode = mode;
  }
  applyStructuredXhttpExtraFields(xhttpSettings, downloadSettings, {
    excludeHostHeader: true,
    xmuxTarget: "extra"
  });
  if (Object.keys(xhttpSettings).length > 0) {
    result.xhttpSettings = xhttpSettings;
  }
  if (Object.keys(result).length === 0 && normalizedNetwork == null) {
    return void 0;
  }
  return {
    ...result.address != null ? { address: result.address } : {},
    network: normalizedNetwork || "xhttp",
    ...result.port != null ? { port: result.port } : {},
    ...result.security != null ? { security: result.security } : {},
    ...result.tlsSettings != null ? { tlsSettings: result.tlsSettings } : {},
    ...result.realitySettings != null ? { realitySettings: result.realitySettings } : {},
    ...result.xhttpSettings != null ? { xhttpSettings: result.xhttpSettings } : {}
  };
}
function buildStructuredVlessExtraObject(proxy) {
  const xhttpOpts = proxy["xhttp-opts"] || {};
  const extra = {};
  applyStructuredXhttpExtraFields(extra, xhttpOpts, {
    excludeHostHeader: true,
    xmuxTarget: "root"
  });
  const downloadSettings = buildXhttpDownloadSettings(
    xhttpOpts["download-settings"],
    xhttpOpts,
    proxy
  );
  if (downloadSettings) {
    extra.downloadSettings = downloadSettings;
  }
  return Object.keys(extra).length > 0 ? extra : void 0;
}
function cloneXhttpExtraValue(value) {
  if (Array.isArray(value)) {
    return value.map(cloneXhttpExtraValue);
  }
  if (isPlainObject(value)) {
    const clonedValue = {};
    for (const [key, entryValue] of Object.entries(value)) {
      clonedValue[key] = cloneXhttpExtraValue(entryValue);
    }
    return clonedValue;
  }
  return value;
}
function mergeUnsupportedXhttpExtraValue(baseValue, unsupportedValue) {
  if (baseValue == null) {
    return cloneXhttpExtraValue(unsupportedValue);
  }
  if (Array.isArray(baseValue) || Array.isArray(unsupportedValue)) {
    return cloneXhttpExtraValue(baseValue);
  }
  if (isPlainObject(baseValue) && isPlainObject(unsupportedValue)) {
    return mergeUnsupportedXhttpExtraObject(baseValue, unsupportedValue);
  }
  return cloneXhttpExtraValue(baseValue);
}
function mergeUnsupportedXhttpExtraObject(baseObject, unsupportedObject) {
  const mergedExtra = isPlainObject(baseObject) ? cloneXhttpExtraValue(baseObject) : {};
  if (!isPlainObject(unsupportedObject)) {
    return mergedExtra;
  }
  for (const [key, value] of Object.entries(unsupportedObject)) {
    if (!Object.prototype.hasOwnProperty.call(mergedExtra, key)) {
      mergedExtra[key] = cloneXhttpExtraValue(value);
      continue;
    }
    mergedExtra[key] = mergeUnsupportedXhttpExtraValue(
      mergedExtra[key],
      value
    );
  }
  return mergedExtra;
}
function serializeUriJsonValue(value) {
  if (typeof value === "string") {
    return value;
  }
  if (isPlainObject(value)) {
    return JSON.stringify(value);
  }
  return void 0;
}
function buildVlessExtra(proxy) {
  const explicitExtraOverride = serializeUriJsonValue(proxy._extra);
  if (explicitExtraOverride != null) {
    return explicitExtraOverride;
  }
  if (proxy.network !== "xhttp") {
    return proxy._extra || "";
  }
  const structuredExtra = buildStructuredVlessExtraObject(proxy);
  const mergedExtra = mergeUnsupportedXhttpExtraObject(
    structuredExtra,
    proxy._extra_unsupported
  );
  return Object.keys(mergedExtra).length > 0 ? JSON.stringify(mergedExtra) : "";
}
function vless2(proxy) {
  let security = "none";
  const isReality = proxy["reality-opts"];
  let sid = "";
  let pbk = "";
  let spx = "";
  if (isReality) {
    security = "reality";
    const publicKey = proxy["reality-opts"]?.["public-key"];
    if (publicKey) {
      pbk = `&pbk=${encodeURIComponent(publicKey)}`;
      const mlkem = proxy["reality-opts"]["support-x25519mlkem768"];
      if (mlkem) {
        pbk += `&support-x25519mlkem768=${encodeURIComponent(mlkem)}`;
      }
    }
    const shortId = proxy["reality-opts"]?.["short-id"];
    if (shortId) {
      sid = `&sid=${encodeURIComponent(shortId)}`;
    }
    const spiderX = proxy["reality-opts"]?.["_spider-x"];
    if (spiderX) {
      spx = `&spx=${encodeURIComponent(spiderX)}`;
    }
  } else if (proxy.tls) {
    security = "tls";
  }
  let alpn = "";
  if (proxy.alpn) {
    alpn = `&alpn=${encodeURIComponent(
      Array.isArray(proxy.alpn) ? proxy.alpn : proxy.alpn.join(",")
    )}`;
  }
  let allowInsecure = "";
  if (proxy["skip-cert-verify"]) {
    allowInsecure = `&allowInsecure=1`;
  }
  let h2 = "";
  if (proxy._h2) {
    h2 = `&h2=1`;
  }
  let pcs = "";
  if (proxy["tls-fingerprint"]) {
    pcs = `&pcs=${encodeURIComponent(proxy["tls-fingerprint"])}`;
  }
  let vcn = "";
  const certNames = Array.isArray(proxy._vcn) ? proxy._vcn.join(",") : proxy["name-cert-verify"];
  if (Array.isArray(proxy._vcn) || certNames) {
    vcn = `&vcn=${encodeURIComponent(certNames)}`;
  }
  let ech = "";
  const echConfigList = buildXrayEchConfigListFromMihomo(
    proxy["ech-opts"],
    proxy._echConfigList,
    {
      dnsFieldPath: "ech-opts._dns",
      warnDefaultDns: (context) => warnEchDefaultDns({
        ...context,
        echOptsPath: "ech-opts",
        proxyName: proxy.name
      })
    }
  );
  if (echConfigList) {
    ech = `&ech=${encodeURIComponent(echConfigList)}`;
  }
  let sni = "";
  if (proxy.sni) {
    sni = `&sni=${encodeURIComponent(proxy.sni)}`;
  }
  let fp = "";
  if (proxy["client-fingerprint"]) {
    fp = `&fp=${encodeURIComponent(proxy["client-fingerprint"])}`;
  }
  let flow = "";
  if (proxy.flow) {
    flow = `&flow=${encodeURIComponent(proxy.flow)}`;
  }
  let extra = "";
  const extraPayload = buildVlessExtra(proxy);
  if (extraPayload) {
    extra = `&extra=${encodeURIComponent(extraPayload)}`;
  }
  let fm = "";
  const finalmaskPayload = serializeUriJsonValue(proxy._finalmask);
  if (finalmaskPayload) {
    fm = `&fm=${encodeURIComponent(finalmaskPayload)}`;
  }
  let mode = "";
  if (["xhttp"].includes(proxy.network) && proxy[`${proxy.network}-opts`]?.mode) {
    mode = `&mode=${encodeURIComponent(
      proxy[`${proxy.network}-opts`].mode
    )}`;
  } else if (proxy._mode) {
    mode = `&mode=${encodeURIComponent(proxy._mode)}`;
  }
  let pqv = "";
  if (proxy._pqv) {
    pqv = `&pqv=${encodeURIComponent(proxy._pqv)}`;
  }
  let encryption = "";
  if (proxy.encryption) {
    encryption = `&encryption=${encodeURIComponent(proxy.encryption)}`;
  }
  let vlessType = proxy.network;
  if (proxy.network === "ws" && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
    vlessType = "httpupgrade";
  } else if (proxy.network === "http") {
    vlessType = "tcp";
  } else if (proxy.network === "h2") {
    vlessType = "http";
  }
  let vlessTransport = `&type=${encodeURIComponent(vlessType)}`;
  if (proxy.network === "http") {
    vlessTransport += "&headerType=http";
  }
  if (["grpc"].includes(proxy.network)) {
    vlessTransport += `&mode=${encodeURIComponent(
      proxy[`${proxy.network}-opts`]?.["_grpc-type"] || "gun"
    )}`;
    const authority = proxy[`${proxy.network}-opts`]?.["_grpc-authority"];
    if (authority) {
      vlessTransport += `&authority=${encodeURIComponent(authority)}`;
    }
  }
  const transportOpts = proxy[`${proxy.network}-opts`] || {};
  const isVlessHttpUpgrade = proxy.network === "ws" && transportOpts?.["v2ray-http-upgrade"];
  let vlessTransportServiceName = transportOpts?.[`${proxy.network}-service-name`];
  let vlessTransportPath = transportOpts?.path;
  let vlessTransportHost = getTransportHost(proxy.network, transportOpts);
  const vlessWsEarlyData = getSafeEarlyDataValue(
    proxy["ws-opts"]?.["max-early-data"]
  );
  if (Array.isArray(vlessTransportPath)) {
    vlessTransportPath = vlessTransportPath[0];
  }
  if (isVlessHttpUpgrade && transportOpts?.["v2ray-http-upgrade-fast-open"]) {
    vlessTransportPath = setHttpUpgradeEarlyDataPath(
      vlessTransportPath,
      transportOpts
    );
  } else if (proxy.network === "ws" && proxy["ws-opts"]?.["max-early-data"] != null && vlessTransportPath) {
    vlessTransportPath = extractPathQueryParam(
      vlessTransportPath,
      "ed"
    ).path;
  }
  if (vlessTransportPath) {
    vlessTransport += `&path=${encodeURIComponent(vlessTransportPath)}`;
  }
  if (vlessTransportHost) {
    vlessTransport += `&host=${encodeURIComponent(
      Array.isArray(vlessTransportHost) ? vlessTransportHost[0] : vlessTransportHost
    )}`;
  }
  if (vlessTransportServiceName) {
    vlessTransport += `&serviceName=${encodeURIComponent(
      vlessTransportServiceName
    )}`;
  }
  if (proxy.network === "http" && proxy["http-opts"]?.method) {
    vlessTransport += `&method=${encodeURIComponent(
      proxy["http-opts"].method
    )}`;
  }
  if (proxy.network === "kcp") {
    if (proxy.seed) {
      vlessTransport += `&seed=${encodeURIComponent(proxy.seed)}`;
    }
    if (proxy.headerType) {
      vlessTransport += `&headerType=${encodeURIComponent(
        proxy.headerType
      )}`;
    }
  }
  if (proxy.network === "ws" && !isVlessHttpUpgrade && vlessWsEarlyData !== "") {
    vlessTransport += `&ed=${encodeURIComponent(vlessWsEarlyData)}`;
  }
  const earlyDataHeaderName = proxy["ws-opts"]?.["early-data-header-name"];
  if (earlyDataHeaderName && (isVlessHttpUpgrade || proxy["ws-opts"]?.["max-early-data"] == null || earlyDataHeaderName !== "Sec-WebSocket-Protocol")) {
    vlessTransport += `&eh=${encodeURIComponent(earlyDataHeaderName)}`;
  }
  let packetEncoding = "";
  let canonicalPacketEncoding;
  if (proxy["packet-encoding"] != null) {
    canonicalPacketEncoding = `${proxy["packet-encoding"]}`.trim().toLowerCase();
  } else if (proxy.xudp) {
    canonicalPacketEncoding = "xudp";
  } else if (proxy["packet-addr"]) {
    canonicalPacketEncoding = "packetaddr";
  } else if (proxy.udp === true) {
    canonicalPacketEncoding = "";
  }
  switch (canonicalPacketEncoding) {
    case "":
      packetEncoding = "&packetEncoding=none";
      break;
    case "packetaddr":
      packetEncoding = "&packetEncoding=packet";
      break;
    case "xudp":
      packetEncoding = "&packetEncoding=xudp";
      break;
  }
  return `vless://${proxy.uuid}@${proxy.server}:${proxy.port}?security=${encodeURIComponent(
    security
  )}${vlessTransport}${packetEncoding}${alpn}${allowInsecure}${pcs}${vcn}${ech}${h2}${sni}${fp}${flow}${sid}${spx}${pbk}${mode}${extra}${fm}${pqv}${encryption}#${encodeURIComponent(
    proxy.name
  )}`;
}
function URI_Producer() {
  const type = "SINGLE";
  const produce2 = (proxy) => {
    let result = "";
    delete proxy.subName;
    delete proxy.collectionName;
    delete proxy.id;
    delete proxy.resolved;
    delete proxy["no-resolve"];
    for (const key in proxy) {
      if (proxy[key] == null) {
        delete proxy[key];
      }
    }
    if ([
      "tuic",
      "hysteria",
      "hysteria2",
      "juicity",
      "trusttunnel"
    ].includes(proxy.type)) {
      delete proxy.tls;
    }
    if (!["vmess"].includes(proxy.type) && proxy.server && isIPv6(proxy.server)) {
      proxy.server = `[${proxy.server}]`;
    }
    switch (proxy.type) {
      case "socks5":
        result = `socks://${encodeURIComponent(
          Base644.encode(
            `${proxy.username ?? ""}:${proxy.password ?? ""}`
          )
        )}@${proxy.server}:${proxy.port}#${proxy.name}`;
        break;
      case "ss":
        const userinfo = `${proxy.cipher}:${proxy.password}`;
        result = `ss://${proxy.cipher?.startsWith("2022-blake3-") ? `${encodeURIComponent(
          proxy.cipher
        )}:${encodeURIComponent(proxy.password)}` : Base644.encode(userinfo)}@${proxy.server}:${proxy.port}${proxy.plugin ? "/" : ""}`;
        let query = "";
        if (proxy.plugin) {
          query += "&plugin=";
          const opts = proxy["plugin-opts"];
          switch (proxy.plugin) {
            case "obfs":
              query += encodeURIComponent(
                `simple-obfs;obfs=${opts.mode}${opts.host ? ";obfs-host=" + opts.host : ""}`
              );
              break;
            case "v2ray-plugin":
              const mux = normalizePluginMuxValue(opts.mux);
              query += encodeURIComponent(
                `v2ray-plugin;obfs=${opts.mode};mode=${opts.mode}${opts.host ? ";obfs-host=" + opts.host : ""}${opts.host ? ";host=" + opts.host : ""}${opts.path ? ";path=" + opts.path : ""}${opts.tls ? ";tls" : ""}${opts.sni ? ";sni=" + opts.sni : ""}${opts["skip-cert-verify"] ? ";skip-cert-verify=" + opts["skip-cert-verify"] : ""}${mux != null ? ";mux=" + mux : ""}`
              );
              break;
            case "shadow-tls":
              query += encodeURIComponent(
                `shadow-tls;host=${opts.host};password=${opts.password};version=${opts.version}`
              );
              break;
            default:
              throw new Error(
                `Unsupported plugin option: ${proxy.plugin}`
              );
          }
        }
        if (proxy["udp-over-tcp"]) {
          query += "&uot=1";
        }
        if (proxy.tfo) {
          query += "&tfo=1";
        }
        query += `&udp=${proxy.udp ? 1 : 0}`;
        let ssTransport = "";
        if (proxy.network) {
          let ssType = proxy.network;
          if (proxy.network === "ws" && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
            ssType = "httpupgrade";
          }
          ssTransport = `&type=${encodeURIComponent(ssType)}`;
          if (["grpc"].includes(proxy.network)) {
            let ssTransportServiceName = proxy[`${proxy.network}-opts`]?.[`${proxy.network}-service-name`];
            let ssTransportAuthority = proxy[`${proxy.network}-opts`]?.["_grpc-authority"];
            if (ssTransportServiceName) {
              ssTransport += `&serviceName=${encodeURIComponent(
                ssTransportServiceName
              )}`;
            }
            if (ssTransportAuthority) {
              ssTransport += `&authority=${encodeURIComponent(
                ssTransportAuthority
              )}`;
            }
            ssTransport += `&mode=${encodeURIComponent(
              proxy[`${proxy.network}-opts`]?.["_grpc-type"] || "gun"
            )}`;
          }
          const ssTransportOpts = proxy[`${proxy.network}-opts`] || {};
          const isSsHttpUpgrade = proxy.network === "ws" && ssTransportOpts?.["v2ray-http-upgrade"];
          let ssTransportPath = ssTransportOpts?.path;
          let ssTransportHost = ssTransportOpts?.headers?.Host;
          if (Array.isArray(ssTransportPath)) {
            ssTransportPath = ssTransportPath[0];
          }
          if (isSsHttpUpgrade) {
            ssTransportPath = setHttpUpgradeEarlyDataPath(
              ssTransportPath,
              ssTransportOpts
            );
          } else if (proxy.network === "ws") {
            ssTransportPath = setWebSocketEarlyDataPath(
              ssTransportPath,
              ssTransportOpts
            );
          }
          if (ssTransportPath) {
            ssTransport += `&path=${encodeURIComponent(
              ssTransportPath
            )}`;
          }
          if (ssTransportHost) {
            ssTransport += `&host=${encodeURIComponent(
              Array.isArray(ssTransportHost) ? ssTransportHost[0] : ssTransportHost
            )}`;
          }
        }
        let ssFp = "";
        if (proxy["client-fingerprint"]) {
          ssFp = `&fp=${encodeURIComponent(
            proxy["client-fingerprint"]
          )}`;
        }
        let ssAlpn = "";
        if (proxy.alpn) {
          ssAlpn = `&alpn=${encodeURIComponent(
            Array.isArray(proxy.alpn) ? proxy.alpn : proxy.alpn.join(",")
          )}`;
        }
        const ssIsReality = proxy["reality-opts"];
        let ssSid = "";
        let ssPbk = "";
        let ssSpx = "";
        let ssSecurity = proxy.tls ? "&security=tls" : "";
        let ssMode = "";
        const ssExtra = proxy._extra && (ssIsReality || proxy.network === "xhttp") ? `&extra=${encodeURIComponent(proxy._extra)}` : "";
        if (ssIsReality) {
          ssSecurity = `&security=reality`;
          const publicKey = proxy["reality-opts"]?.["public-key"];
          if (publicKey) {
            ssPbk = `&pbk=${encodeURIComponent(publicKey)}`;
          }
          const shortId = proxy["reality-opts"]?.["short-id"];
          if (shortId) {
            ssSid = `&sid=${encodeURIComponent(shortId)}`;
          }
          const spiderX = proxy["reality-opts"]?.["_spider-x"];
          if (spiderX) {
            ssSpx = `&spx=${encodeURIComponent(spiderX)}`;
          }
          if (proxy._mode) {
            ssMode = `&mode=${encodeURIComponent(proxy._mode)}`;
          }
        }
        if (proxy.tls) {
          query += `&sni=${encodeURIComponent(
            proxy.sni || proxy.server
          )}${proxy["skip-cert-verify"] ? "&allowInsecure=1" : ""}`;
        }
        query += `${ssTransport}${ssAlpn}${ssFp}${ssSecurity}${ssSid}${ssPbk}${ssSpx}${ssMode}${ssExtra}#${encodeURIComponent(
          proxy.name
        )}`;
        result += query.replace(/^&/, "?");
        break;
      case "ssr":
        result = `${proxy.server}:${proxy.port}:${proxy.protocol}:${proxy.cipher}:${proxy.obfs}:${Base644.encode(proxy.password)}/`;
        result += `?remarks=${Base644.encode(proxy.name)}${proxy["obfs-param"] ? "&obfsparam=" + Base644.encode(proxy["obfs-param"]) : ""}${proxy["protocol-param"] ? "&protoparam=" + Base644.encode(proxy["protocol-param"]) : ""}`;
        result = "ssr://" + Base644.encode(result);
        break;
      case "vmess":
        if (proxy["reality-opts"] || proxy._finalmask) {
          if (proxy.aead === false || proxy.aead !== true && Number(proxy.alterId || 0) !== 0) {
            throw new Error(
              "VMess query URI format cannot represent non-AEAD authentication (alterId must be 0)"
            );
          }
          result = vless2({
            ...proxy,
            server: isIPv6(proxy.server) ? `[${proxy.server}]` : proxy.server,
            network: proxy.network || "tcp",
            encryption: normalizeVmessSecurity(proxy.cipher),
            flow: void 0
          }).replace(/^vless:\/\//, "vmess://");
          break;
        }
        let type2 = "";
        let net = proxy.network || "tcp";
        if (proxy.network === "http") {
          net = "tcp";
          type2 = "http";
        } else if (proxy.network === "ws" && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
          net = "httpupgrade";
        }
        result = {
          v: "2",
          ps: proxy.name,
          add: proxy.server,
          port: `${proxy.port}`,
          id: proxy.uuid,
          aid: `${proxy.alterId || 0}`,
          scy: normalizeVmessSecurity(proxy.cipher),
          net,
          type: type2,
          tls: proxy.tls ? "tls" : "",
          alpn: Array.isArray(proxy.alpn) ? proxy.alpn.join(",") : proxy.alpn,
          fp: proxy["client-fingerprint"]
        };
        if (proxy.tls && proxy.sni) {
          result.sni = proxy.sni;
        }
        if (proxy.network) {
          const vmessTransportOpts = proxy[`${proxy.network}-opts`] || {};
          const isVmessHttpUpgrade = proxy.network === "ws" && vmessTransportOpts?.["v2ray-http-upgrade"];
          let vmessTransportPath = vmessTransportOpts?.path;
          let vmessTransportHost = getTransportHost(
            proxy.network,
            vmessTransportOpts
          );
          if (["grpc"].includes(proxy.network)) {
            result.path = proxy[`${proxy.network}-opts`]?.["grpc-service-name"];
            result.type = proxy[`${proxy.network}-opts`]?.["_grpc-type"] || "gun";
            result.host = proxy[`${proxy.network}-opts`]?.["_grpc-authority"];
          } else if (["kcp", "quic"].includes(proxy.network)) {
            result.type = proxy[`${proxy.network}-opts`]?.[`_${proxy.network}-type`] || "none";
            result.host = proxy[`${proxy.network}-opts`]?.[`_${proxy.network}-host`];
            result.path = proxy[`${proxy.network}-opts`]?.[`_${proxy.network}-path`];
          } else {
            if (Array.isArray(vmessTransportPath)) {
              vmessTransportPath = vmessTransportPath[0];
            }
            if (isVmessHttpUpgrade) {
              vmessTransportPath = setHttpUpgradeEarlyDataPath(
                vmessTransportPath,
                vmessTransportOpts
              );
            } else if (proxy.network === "ws") {
              vmessTransportPath = setWebSocketEarlyDataPath(
                vmessTransportPath,
                vmessTransportOpts
              );
            }
            if (vmessTransportPath) {
              result.path = vmessTransportPath;
            }
            if (vmessTransportHost) {
              result.host = Array.isArray(vmessTransportHost) ? proxy.network === "h2" ? vmessTransportHost.join(",") : vmessTransportHost[0] : vmessTransportHost;
            }
          }
        }
        result = "vmess://" + Base644.encode(JSON.stringify(result));
        break;
      case "vless":
        result = vless2(proxy);
        break;
      case "trojan":
        let trojanTransport = "";
        if (proxy.network) {
          let trojanType = proxy.network;
          if (proxy.network === "ws" && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
            trojanType = "httpupgrade";
          }
          trojanTransport = `&type=${encodeURIComponent(trojanType)}`;
          if (["grpc"].includes(proxy.network)) {
            let trojanTransportServiceName = proxy[`${proxy.network}-opts`]?.[`${proxy.network}-service-name`];
            let trojanTransportAuthority = proxy[`${proxy.network}-opts`]?.["_grpc-authority"];
            if (trojanTransportServiceName) {
              trojanTransport += `&serviceName=${encodeURIComponent(
                trojanTransportServiceName
              )}`;
            }
            if (trojanTransportAuthority) {
              trojanTransport += `&authority=${encodeURIComponent(
                trojanTransportAuthority
              )}`;
            }
            trojanTransport += `&mode=${encodeURIComponent(
              proxy[`${proxy.network}-opts`]?.["_grpc-type"] || "gun"
            )}`;
          }
          const trojanTransportOpts = proxy[`${proxy.network}-opts`] || {};
          const isTrojanHttpUpgrade = proxy.network === "ws" && trojanTransportOpts?.["v2ray-http-upgrade"];
          let trojanTransportPath = trojanTransportOpts?.path;
          let trojanTransportHost = trojanTransportOpts?.headers?.Host;
          if (Array.isArray(trojanTransportPath)) {
            trojanTransportPath = trojanTransportPath[0];
          }
          if (isTrojanHttpUpgrade) {
            trojanTransportPath = setHttpUpgradeEarlyDataPath(
              trojanTransportPath,
              trojanTransportOpts
            );
          } else if (proxy.network === "ws") {
            trojanTransportPath = setWebSocketEarlyDataPath(
              trojanTransportPath,
              trojanTransportOpts
            );
          }
          if (trojanTransportPath) {
            trojanTransport += `&path=${encodeURIComponent(
              trojanTransportPath
            )}`;
          }
          if (trojanTransportHost) {
            trojanTransport += `&host=${encodeURIComponent(
              Array.isArray(trojanTransportHost) ? trojanTransportHost[0] : trojanTransportHost
            )}`;
          }
        }
        let trojanFp = "";
        if (proxy["client-fingerprint"]) {
          trojanFp = `&fp=${encodeURIComponent(
            proxy["client-fingerprint"]
          )}`;
        }
        let trojanPcs = "";
        if (proxy["tls-fingerprint"]) {
          trojanPcs = `&pcs=${encodeURIComponent(
            proxy["tls-fingerprint"]
          )}`;
        }
        let trojanVcn = "";
        const trojanCertNames = Array.isArray(proxy._vcn) ? proxy._vcn.join(",") : proxy["name-cert-verify"];
        if (Array.isArray(proxy._vcn) || trojanCertNames) {
          trojanVcn = `&vcn=${encodeURIComponent(trojanCertNames)}`;
        }
        let trojanAlpn = "";
        if (proxy.alpn) {
          trojanAlpn = `&alpn=${encodeURIComponent(
            Array.isArray(proxy.alpn) ? proxy.alpn : proxy.alpn.join(",")
          )}`;
        }
        const trojanIsReality = proxy["reality-opts"];
        let trojanSid = "";
        let trojanPbk = "";
        let trojanSpx = "";
        let trojanSecurity = "";
        let trojanMode = "";
        let trojanExtra = "";
        if (trojanIsReality) {
          trojanSecurity = `&security=reality`;
          const publicKey = proxy["reality-opts"]?.["public-key"];
          if (publicKey) {
            trojanPbk = `&pbk=${encodeURIComponent(publicKey)}`;
          }
          const shortId = proxy["reality-opts"]?.["short-id"];
          if (shortId) {
            trojanSid = `&sid=${encodeURIComponent(shortId)}`;
          }
          const spiderX = proxy["reality-opts"]?.["_spider-x"];
          if (spiderX) {
            trojanSpx = `&spx=${encodeURIComponent(spiderX)}`;
          }
          if (proxy._extra) {
            trojanExtra = `&extra=${encodeURIComponent(
              proxy._extra
            )}`;
          }
          if (proxy._mode) {
            trojanMode = `&mode=${encodeURIComponent(proxy._mode)}`;
          }
        }
        result = `trojan://${encodeURIComponent(proxy.password)}@${proxy.server}:${proxy.port}?sni=${encodeURIComponent(
          proxy.sni || proxy.server
        )}${proxy["skip-cert-verify"] ? "&allowInsecure=1" : ""}${trojanTransport}${trojanAlpn}${trojanFp}${trojanPcs}${trojanVcn}${trojanSecurity}${trojanSid}${trojanPbk}${trojanSpx}${trojanMode}${trojanExtra}#${encodeURIComponent(
          proxy.name
        )}`;
        break;
      case "hysteria2":
        let hysteria2params = [];
        if (proxy["hop-interval"]) {
          hysteria2params.push(
            `hop-interval=${proxy["hop-interval"]}`
          );
        }
        if (proxy["keepalive"]) {
          hysteria2params.push(`keepalive=${proxy["keepalive"]}`);
        }
        if (proxy["skip-cert-verify"]) {
          hysteria2params.push(`insecure=1`);
        }
        if (proxy.obfs) {
          hysteria2params.push(
            `obfs=${encodeURIComponent(proxy.obfs)}`
          );
          if (proxy["obfs-password"]) {
            hysteria2params.push(
              `obfs-password=${encodeURIComponent(
                proxy["obfs-password"]
              )}`
            );
          }
        }
        if (proxy.sni) {
          hysteria2params.push(
            `sni=${encodeURIComponent(proxy.sni)}`
          );
        }
        if (proxy.ports) {
          hysteria2params.push(`mport=${proxy.ports}`);
        }
        if (proxy["tls-fingerprint"]) {
          hysteria2params.push(
            `pinSHA256=${encodeURIComponent(
              proxy["tls-fingerprint"]
            )}`
          );
        }
        if (proxy.tfo) {
          hysteria2params.push(`fastopen=1`);
        }
        const hysteria2Ech = buildXrayEchConfigListFromMihomo(
          proxy["ech-opts"]
        );
        if (hysteria2Ech) {
          hysteria2params.push(
            `ech=${encodeURIComponent(hysteria2Ech)}`
          );
        }
        result = `hysteria2://${encodeURIComponent(proxy.password)}@${proxy.server}:${proxy.port}?${hysteria2params.join(
          "&"
        )}#${encodeURIComponent(proxy.name)}`;
        break;
      case "hysteria":
        let hysteriaParams = [];
        Object.keys(proxy).forEach((key) => {
          if (!["name", "type", "server", "port"].includes(key)) {
            const i = key.replace(/-/, "_");
            if (["alpn"].includes(key)) {
              if (proxy[key]) {
                hysteriaParams.push(
                  `${i}=${encodeURIComponent(
                    Array.isArray(proxy[key]) ? proxy[key][0] : proxy[key]
                  )}`
                );
              }
            } else if (["skip-cert-verify"].includes(key)) {
              if (proxy[key]) {
                hysteriaParams.push(`insecure=1`);
              }
            } else if (["tfo", "fast-open"].includes(key)) {
              if (proxy[key] && !hysteriaParams.includes("fastopen=1")) {
                hysteriaParams.push(`fastopen=1`);
              }
            } else if (["ports"].includes(key)) {
              hysteriaParams.push(`mport=${proxy[key]}`);
            } else if (["auth-str"].includes(key)) {
              hysteriaParams.push(`auth=${proxy[key]}`);
            } else if (["up"].includes(key)) {
              hysteriaParams.push(`upmbps=${proxy[key]}`);
            } else if (["down"].includes(key)) {
              hysteriaParams.push(`downmbps=${proxy[key]}`);
            } else if (["_obfs"].includes(key)) {
              hysteriaParams.push(`obfs=${proxy[key]}`);
            } else if (["obfs"].includes(key)) {
              hysteriaParams.push(`obfsParam=${proxy[key]}`);
            } else if (["sni"].includes(key)) {
              hysteriaParams.push(`peer=${proxy[key]}`);
            } else if (proxy[key] && !/^_/i.test(key)) {
              hysteriaParams.push(
                `${i}=${encodeURIComponent(proxy[key])}`
              );
            }
          }
        });
        result = `hysteria://${proxy.server}:${proxy.port}?${hysteriaParams.join("&")}#${encodeURIComponent(
          proxy.name
        )}`;
        break;
      case "tuic":
        if (!proxy.token || proxy.token.length === 0) {
          let tuicParams = [];
          Object.keys(proxy).forEach((key) => {
            if (![
              "name",
              "type",
              "uuid",
              "password",
              "server",
              "port",
              "tls"
            ].includes(key)) {
              const i = key.replace(/-/, "_");
              if (["alpn"].includes(key)) {
                if (proxy[key]) {
                  tuicParams.push(
                    `${i}=${encodeURIComponent(
                      Array.isArray(proxy[key]) ? proxy[key][0] : proxy[key]
                    )}`
                  );
                }
              } else if (["skip-cert-verify"].includes(key)) {
                if (proxy[key]) {
                  tuicParams.push(`allow_insecure=1`);
                }
              } else if (["tfo", "fast-open"].includes(key)) {
                if (proxy[key] && !tuicParams.includes("fast_open=1")) {
                  tuicParams.push(`fast_open=1`);
                }
              } else if (["disable-sni", "reduce-rtt"].includes(key) && proxy[key]) {
                tuicParams.push(`${i.replace(/-/g, "_")}=1`);
              } else if (["congestion-controller"].includes(key)) {
                tuicParams.push(
                  `congestion_control=${proxy[key]}`
                );
              } else if (proxy[key] && !/^_/i.test(key)) {
                tuicParams.push(
                  `${i.replace(
                    /-/g,
                    "_"
                  )}=${encodeURIComponent(proxy[key])}`
                );
              }
            }
          });
          result = `tuic://${encodeURIComponent(
            proxy.uuid
          )}:${encodeURIComponent(proxy.password)}@${proxy.server}:${proxy.port}?${tuicParams.join("&")}#${encodeURIComponent(
            proxy.name
          )}`;
        }
        break;
      case "anytls":
        result = vless2({
          ...proxy,
          // vless() writes the uuid as is; a password may contain @, :, # etc.
          uuid: encodeURIComponent(proxy.password),
          network: proxy.network || "tcp"
        }).replace("vless", "anytls");
        let anytlsParams = [];
        Object.keys(proxy).forEach((key) => {
          if (![
            "name",
            "type",
            "password",
            "server",
            "port",
            "tls"
          ].includes(key)) {
            const i = key.replace(/-/, "_");
            if (["alpn"].includes(key)) {
              if (proxy[key]) {
                anytlsParams.push(
                  `${i}=${encodeURIComponent(
                    Array.isArray(proxy[key]) ? proxy[key][0] : proxy[key]
                  )}`
                );
              }
            } else if (["skip-cert-verify"].includes(key)) {
              if (proxy[key]) {
                anytlsParams.push(`insecure=1`);
              }
            } else if (["udp"].includes(key)) {
              if (proxy[key]) {
                anytlsParams.push(`udp=1`);
              }
            } else if (proxy[key] && !/^_|client-fingerprint/i.test(key) && ["number", "string", "boolean"].includes(
              typeof proxy[key]
            )) {
              anytlsParams.push(
                `${i.replace(/-/g, "_")}=${encodeURIComponent(
                  proxy[key]
                )}`
              );
            }
          }
        });
        const urlParts = result.split("?");
        let baseUrl = urlParts[0];
        let existingParams = {};
        if (urlParts.length > 1) {
          const queryString = urlParts[1].split("#")[0];
          const pairs = queryString.split("&");
          pairs.forEach((pair) => {
            const [key, value] = pair.split("=");
            if (key) {
              existingParams[key] = value;
            }
          });
        }
        anytlsParams.forEach((param) => {
          const [key, value] = param.split("=");
          if (key) {
            existingParams[key] = value;
          }
        });
        const newParams = Object.keys(existingParams).map((key) => `${key}=${existingParams[key]}`).join("&");
        const fragmentMatch = result.match(/#(.*)$/);
        const fragment = fragmentMatch ? `#${fragmentMatch[1]}` : "";
        result = `${baseUrl}?${newParams}${fragment}`;
        break;
      case "mieru": {
        const port = proxy["port-range"] || proxy.port;
        const username = encodeURIComponent(proxy.username ?? "");
        const password = encodeURIComponent(proxy.password ?? "");
        if (!proxy.server || !port || !username || !password) {
          throw new Error(
            "Mieru URI requires a server, port and credentials"
          );
        }
        const params = [
          `port=${encodeURIComponent(port)}`,
          `protocol=${encodeURIComponent(proxy.transport || "TCP")}`,
          `profile=${encodeURIComponent(proxy.name || proxy.server)}`
        ];
        for (const key of [
          "multiplexing",
          "handshake-mode",
          "traffic-pattern"
        ]) {
          if (proxy[key])
            params.push(`${key}=${encodeURIComponent(proxy[key])}`);
        }
        result = `mierus://${username}:${password}@${proxy.server}?${params.join("&")}`;
        break;
      }
      case "wireguard":
        let wireguardParams = [];
        Object.keys(proxy).forEach((key) => {
          if (![
            "name",
            "type",
            "server",
            "port",
            "ip",
            "ipv6",
            "ip-cidr",
            "ipv6-cidr",
            "private-key"
          ].includes(key)) {
            if (["public-key"].includes(key)) {
              wireguardParams.push(
                `publickey=${encodeURIComponent(proxy[key])}`
              );
            } else if (["udp"].includes(key)) {
              if (proxy[key]) {
                wireguardParams.push(`${key}=1`);
              }
            } else if (proxy[key] && !/^_/i.test(key)) {
              wireguardParams.push(
                `${key}=${encodeURIComponent(proxy[key])}`
              );
            }
          }
        });
        const wireguardIPv4 = getWireGuardAddressWithCIDR(
          proxy,
          "ipv4"
        );
        const wireguardIPv6 = getWireGuardAddressWithCIDR(
          proxy,
          "ipv6"
        );
        if (wireguardIPv4 && wireguardIPv6) {
          wireguardParams.push(
            `address=${encodeURIComponent(
              `${wireguardIPv4},${wireguardIPv6}`
            )}`
          );
        } else if (wireguardIPv4) {
          wireguardParams.push(
            `address=${encodeURIComponent(wireguardIPv4)}`
          );
        } else if (wireguardIPv6) {
          wireguardParams.push(
            `address=${encodeURIComponent(wireguardIPv6)}`
          );
        }
        result = `wireguard://${encodeURIComponent(
          proxy["private-key"]
        )}@${proxy.server}:${proxy.port}/?${wireguardParams.join(
          "&"
        )}#${encodeURIComponent(proxy.name)}`;
        break;
    }
    return result;
  };
  return { type, produce: produce2 };
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/v2ray.js
import { Base64 as Base645 } from "js-base64";
var URI = URI_Producer();
function V2Ray_Producer() {
  const type = "ALL";
  const produce2 = (proxies) => {
    let result = [];
    proxies.map((proxy) => {
      try {
        result.push(URI.produce(proxy));
      } catch (err) {
        app_default.error(`Cannot produce proxy: ${proxy.name}
Reason: ${err}`);
      }
    });
    return Base645.encode(result.join("\n"));
  };
  return { type, produce: produce2 };
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/qx.js
var import_buffer6 = __toESM(require_buffer());
var targetPlatform4 = "QX";
function encodeQxAlpn(alpn) {
  const protocols = (Array.isArray(alpn) ? alpn : `${alpn}`.split(",")).map((protocol) => `${protocol}`.trim()).filter(Boolean);
  return protocols.map((protocol) => {
    const bytes = import_buffer6.Buffer.from(protocol, "utf8");
    if (bytes.length > 255) {
      throw new Error("QX ALPN protocol exceeds 255 bytes");
    }
    return `${bytes.length.toString(16).padStart(2, "0")}${bytes.toString("hex")}`;
  }).join("") || void 0;
}
function appendTlsAlpn(result, proxy) {
  if (isPresent2(proxy, "tls-alpn")) {
    result.append(`,tls-alpn=${proxy["tls-alpn"]}`);
    return;
  }
  const encoded = isPresent2(proxy, "alpn") && encodeQxAlpn(proxy.alpn);
  if (encoded) result.append(`,tls-alpn=${encoded}`);
}
function QX_Producer() {
  const produce2 = (proxy, type, opts = {}) => {
    if (["ws"].includes(proxy.network) && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
      throw new Error(
        `Platform ${targetPlatform4} does not support network ${proxy.network} with http upgrade`
      );
    }
    switch (proxy.type) {
      case "ss":
        return shadowsocks3(proxy);
      case "ssr":
        return shadowsocksr2(proxy);
      case "trojan":
        return trojan3(proxy);
      case "vmess":
        return vmess2(proxy);
      case "http":
        return http3(proxy);
      case "socks5":
        return socks53(proxy);
      case "vless":
        return vless3(proxy);
      case "anytls":
        return anytls3(proxy);
      case "hysteria2":
        return hysteria23(proxy);
      case "mieru":
        return mieru2(proxy);
    }
    throw new Error(
      `Platform ${targetPlatform4} does not support proxy type: ${proxy.type}`
    );
  };
  return {
    produce: (proxy, type, opts = {}) => {
      let result = produce2(proxy, type, opts);
      if (proxy.flow && proxy.flow !== "xtls-rprx-vision") {
        throw new Error(
          `Platform ${targetPlatform4} does not support flow ${proxy.flow}`
        );
      }
      if (proxy["reality-opts"]) {
        if (proxy["reality-opts"]["public-key"]) {
          result = `${result},reality-base64-pubkey=${proxy["reality-opts"]["public-key"]}`;
        }
        if (proxy["reality-opts"]["short-id"]) {
          result = `${result},reality-hex-shortid=${proxy["reality-opts"]["short-id"]}`;
        }
      }
      return result;
    }
  };
}
function getQxHttpObfs(proxy) {
  return ["http", "vmess-http", "vemss-http", "shadowsocks-http"].includes(
    proxy._qx_obfs_http
  ) ? proxy._qx_obfs_http : "http";
}
function appendTlsVerification(result, proxy) {
  const attr = isPresent2(proxy, "name-cert-verify") ? "name-cert-verify" : "skip-cert-verify";
  result.appendIfPresent(
    `,tls-verification=${proxy["name-cert-verify"] ?? !proxy["skip-cert-verify"]}`,
    attr
  );
}
function shadowsocks3(proxy) {
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  const isSSOverTls = isShadowsocksOverTls(proxy);
  if (!proxy.cipher) {
    proxy.cipher = "none";
  }
  if (![
    "none",
    "rc4-md5",
    "rc4-md5-6",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "bf-cfb",
    "cast5-cfb",
    "des-cfb",
    "rc2-cfb",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm"
  ].includes(proxy.cipher)) {
    throw new Error(`cipher ${proxy.cipher} is not supported`);
  }
  append(`shadowsocks=${proxy.server}:${proxy.port}`);
  append(`,method=${proxy.cipher}`);
  append(`,password=${proxy.password}`);
  if (needTls(proxy)) {
    proxy.tls = true;
  }
  if (isSSOverTls) {
    append(`,obfs=over-tls`);
    if (isPresent2(proxy, "sni")) {
      append(`,obfs-host=${proxy.sni}`);
    } else {
      appendIfPresent(`,obfs-host=${proxy.servername}`, "servername");
    }
  } else if (isPresent2(proxy, "plugin")) {
    if (proxy.plugin === "obfs") {
      const opts = proxy["plugin-opts"];
      if (opts.mode === "http") {
        append(`,obfs=${getQxHttpObfs(proxy)}`);
      } else {
        append(`,obfs=${opts.mode}`);
      }
    } else if (proxy.plugin === "v2ray-plugin" && proxy["plugin-opts"].mode === "websocket") {
      const opts = proxy["plugin-opts"];
      if (opts.tls) append(`,obfs=wss`);
      else append(`,obfs=ws`);
    } else {
      throw new Error(`plugin is not supported`);
    }
    appendIfPresent(
      `,obfs-host=${proxy["plugin-opts"].host}`,
      "plugin-opts.host"
    );
    appendIfPresent(
      `,obfs-uri=${proxy["plugin-opts"].path}`,
      "plugin-opts.path"
    );
  }
  if (needTls(proxy) || proxy.plugin === "v2ray-plugin" && proxy["plugin-opts"]?.tls) {
    appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
    appendTlsAlpn(result, proxy);
    appendIfPresent(
      `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
      "tls-no-session-ticket"
    );
    appendIfPresent(
      `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
      "tls-no-session-reuse"
    );
    appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    appendTlsVerification(result, proxy);
    if (!isSSOverTls) {
      appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
    }
  }
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  if (proxy["_ssr_python_uot"]) {
    append(`,udp-over-tcp=true`);
  } else if (proxy["udp-over-tcp"]) {
    if (!proxy["udp-over-tcp-version"] || proxy["udp-over-tcp-version"] === 1) {
      append(`,udp-over-tcp=sp.v1`);
    } else if (proxy["udp-over-tcp-version"] === 2) {
      append(`,udp-over-tcp=sp.v2`);
    }
  }
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function shadowsocksr2(proxy) {
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  append(`shadowsocks=${proxy.server}:${proxy.port}`);
  append(`,method=${proxy.cipher}`);
  append(`,password=${proxy.password}`);
  append(`,ssr-protocol=${proxy.protocol}`);
  appendIfPresent(
    `,ssr-protocol-param=${proxy["protocol-param"]}`,
    "protocol-param"
  );
  appendIfPresent(`,obfs=${proxy.obfs}`, "obfs");
  appendIfPresent(`,obfs-host=${proxy["obfs-param"]}`, "obfs-param");
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function trojan3(proxy) {
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  append(`trojan=${proxy.server}:${proxy.port}`);
  append(`,password=${proxy.password}`);
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      if (needTls(proxy)) append(`,obfs=wss`);
      else append(`,obfs=ws`);
      appendIfPresent(
        `,obfs-uri=${proxy["ws-opts"]?.path}`,
        "ws-opts.path"
      );
      appendIfPresent(
        `,obfs-host=${proxy["ws-opts"]?.headers?.Host}`,
        "ws-opts.headers.Host"
      );
    } else if (!["tcp"].includes(proxy.network)) {
      throw new Error(`network ${proxy.network} is unsupported`);
    }
  }
  if (proxy.network !== "ws" && needTls(proxy)) {
    append(`,over-tls=true`);
  }
  if (needTls(proxy)) {
    appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
    appendTlsAlpn(result, proxy);
    appendIfPresent(
      `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
      "tls-no-session-ticket"
    );
    appendIfPresent(
      `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
      "tls-no-session-reuse"
    );
    appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    appendTlsVerification(result, proxy);
    appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  }
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function vmess2(proxy) {
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  append(`vmess=${proxy.server}:${proxy.port}`);
  let cipher = formatQXVmessMethod(proxy.cipher);
  append(`,method=${cipher}`);
  append(`,password=${proxy.uuid}`);
  if (needTls(proxy)) {
    proxy.tls = true;
  }
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      if (proxy.tls) append(`,obfs=wss`);
      else append(`,obfs=ws`);
    } else if (proxy.network === "http") {
      append(`,obfs=${getQxHttpObfs(proxy)}`);
    } else if (["tcp"].includes(proxy.network)) {
      if (proxy.tls) append(`,obfs=over-tls`);
    } else if (!["tcp"].includes(proxy.network)) {
      throw new Error(`network ${proxy.network} is unsupported`);
    }
    let transportPath = proxy[`${proxy.network}-opts`]?.path;
    let transportHost = proxy[`${proxy.network}-opts`]?.headers?.Host;
    appendIfPresent(
      `,obfs-uri=${Array.isArray(transportPath) ? transportPath[0] : transportPath}`,
      `${proxy.network}-opts.path`
    );
    appendIfPresent(
      `,obfs-host=${Array.isArray(transportHost) ? transportHost[0] : transportHost}`,
      `${proxy.network}-opts.headers.Host`
    );
  } else {
    if (proxy.tls) append(`,obfs=over-tls`);
  }
  if (needTls(proxy)) {
    appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
    appendTlsAlpn(result, proxy);
    appendIfPresent(
      `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
      "tls-no-session-ticket"
    );
    appendIfPresent(
      `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
      "tls-no-session-reuse"
    );
    appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    appendTlsVerification(result, proxy);
    appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  }
  if (isPresent2(proxy, "aead")) {
    append(`,aead=${proxy.aead}`);
  } else {
    append(`,aead=${proxy.alterId === 0}`);
  }
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function vless3(proxy) {
  if (proxy.encryption && proxy.encryption !== "none")
    throw new Error(`VLESS encryption is not supported`);
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  append(`vless=${proxy.server}:${proxy.port}`);
  let cipher = "none";
  append(`,method=${cipher}`);
  append(`,password=${proxy.uuid}`);
  if (needTls(proxy)) {
    proxy.tls = true;
  }
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      if (proxy.tls) append(`,obfs=wss`);
      else append(`,obfs=ws`);
    } else if (proxy.network === "http") {
      append(`,obfs=${getQxHttpObfs(proxy)}`);
    } else if (["tcp"].includes(proxy.network)) {
      if (proxy.tls) append(`,obfs=over-tls`);
    } else if (!["tcp"].includes(proxy.network)) {
      throw new Error(`network ${proxy.network} is unsupported`);
    }
    let transportPath = proxy[`${proxy.network}-opts`]?.path;
    let transportHost = proxy[`${proxy.network}-opts`]?.headers?.Host;
    appendIfPresent(
      `,obfs-uri=${Array.isArray(transportPath) ? transportPath[0] : transportPath}`,
      `${proxy.network}-opts.path`
    );
    appendIfPresent(
      `,obfs-host=${Array.isArray(transportHost) ? transportHost[0] : transportHost}`,
      `${proxy.network}-opts.headers.Host`
    );
  } else {
    if (proxy.tls) append(`,obfs=over-tls`);
  }
  if (needTls(proxy)) {
    appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
    appendTlsAlpn(result, proxy);
    appendIfPresent(
      `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
      "tls-no-session-ticket"
    );
    appendIfPresent(
      `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
      "tls-no-session-reuse"
    );
    appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    appendTlsVerification(result, proxy);
    appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  }
  appendIfPresent(`,vless-flow=${proxy.flow}`, "flow");
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function anytls3(proxy) {
  const network = proxy.network?.trim().toLowerCase();
  if (network && network !== "tcp") {
    throw new Error(
      `Platform ${targetPlatform4} does not support AnyTLS with transport ${proxy.network}`
    );
  }
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  append(`anytls=${proxy.server}:${proxy.port}`);
  append(`,password=${proxy.password}`);
  proxy.tls = true;
  append(`,over-tls=true`);
  appendIfPresent(
    `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
    "tls-pubkey-sha256"
  );
  appendTlsAlpn(result, proxy);
  appendIfPresent(
    `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
    "tls-no-session-ticket"
  );
  appendIfPresent(
    `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
    "tls-no-session-reuse"
  );
  appendIfPresent(
    `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
    "tls-fingerprint"
  );
  appendTlsVerification(result, proxy);
  appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function hysteria23(proxy) {
  const obfs = proxy.obfs || "salamander";
  if (!["salamander", "gecko"].includes(obfs)) {
    throw new Error(
      "QX Hysteria 2 only supports Salamander and Gecko obfuscation"
    );
  }
  const result = new Result(proxy);
  result.append(`hysteria2=${proxy.server}:${proxy.port}`);
  result.appendIfPresent(`,password=${proxy.password}`, "password");
  const ports = String(proxy.ports || "").trim();
  if (ports) result.append(`,port-hopping=${ports.replace(/;/g, ",")}`);
  const interval = Number(proxy["hop-interval"]);
  if (Number.isInteger(interval) && interval >= 5 && interval <= 3600) {
    result.append(`,port-hopping-interval=${interval}`);
  }
  if (isPresent2(proxy, "obfs-password")) {
    const obfsPassword = String(proxy["obfs-password"]);
    if (import_buffer6.Buffer.byteLength(obfsPassword, "utf8") < 4) {
      throw new Error(
        `QX Hysteria 2 ${obfs}-password must be at least 4 bytes`
      );
    }
    result.append(`,${obfs}-password=${obfsPassword}`);
  } else if (obfs === "gecko") {
    throw new Error(
      "QX Hysteria 2 Gecko obfuscation requires gecko-password"
    );
  }
  result.appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  result.appendIfPresent(
    `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
    "tls-pubkey-sha256"
  );
  appendTlsAlpn(result, proxy);
  result.appendIfPresent(
    `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
    "tls-no-session-ticket"
  );
  result.appendIfPresent(
    `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
    "tls-no-session-reuse"
  );
  result.appendIfPresent(
    `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
    "tls-fingerprint"
  );
  appendTlsVerification(result, proxy);
  const bandwidth = String(proxy.down).match(/^\s*(\d+)/)?.[1];
  if (bandwidth) result.append(`,download-bandwidth=${bandwidth}`);
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  result.append(`,tag=${proxy.name}`);
  return result.toString();
}
function http3(proxy) {
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  append(`http=${proxy.server}:${proxy.port}`);
  appendIfPresent(`,username=${proxy.username}`, "username");
  appendIfPresent(`,password=${proxy.password}`, "password");
  if (needTls(proxy)) {
    proxy.tls = true;
  }
  appendIfPresent(`,over-tls=${proxy.tls}`, "tls");
  if (needTls(proxy)) {
    appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
    appendTlsAlpn(result, proxy);
    appendIfPresent(
      `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
      "tls-no-session-ticket"
    );
    appendIfPresent(
      `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
      "tls-no-session-reuse"
    );
    appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    appendTlsVerification(result, proxy);
    appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  }
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function socks53(proxy) {
  const result = new Result(proxy);
  const append = result.append.bind(result);
  const appendIfPresent = result.appendIfPresent.bind(result);
  append(`socks5=${proxy.server}:${proxy.port}`);
  appendIfPresent(`,username=${proxy.username}`, "username");
  appendIfPresent(`,password=${proxy.password}`, "password");
  if (needTls(proxy)) {
    proxy.tls = true;
  }
  appendIfPresent(`,over-tls=${proxy.tls}`, "tls");
  if (needTls(proxy)) {
    appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
    appendTlsAlpn(result, proxy);
    appendIfPresent(
      `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
      "tls-no-session-ticket"
    );
    appendIfPresent(
      `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
      "tls-no-session-reuse"
    );
    appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    appendTlsVerification(result, proxy);
    appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  }
  appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  append(`,tag=${proxy.name}`);
  return result.toString();
}
function mieru2(proxy) {
  const result = new Result(proxy);
  result.append(`mieru=${proxy.server}:${proxy.port}`);
  result.appendIfPresent(`,username=${proxy.username}`, "username");
  result.appendIfPresent(`,password=${proxy.password}`, "password");
  if (needTls(proxy)) {
    proxy.tls = true;
  }
  result.appendIfPresent(`,over-tls=${proxy.tls}`, "tls");
  if (needTls(proxy)) {
    result.appendIfPresent(
      `,tls-pubkey-sha256=${proxy["tls-pubkey-sha256"]}`,
      "tls-pubkey-sha256"
    );
    appendTlsAlpn(result, proxy);
    result.appendIfPresent(
      `,tls-no-session-ticket=${proxy["tls-no-session-ticket"]}`,
      "tls-no-session-ticket"
    );
    result.appendIfPresent(
      `,tls-no-session-reuse=${proxy["tls-no-session-reuse"]}`,
      "tls-no-session-reuse"
    );
    result.appendIfPresent(
      `,tls-cert-sha256=${proxy["tls-fingerprint"]}`,
      "tls-fingerprint"
    );
    appendTlsVerification(result, proxy);
    result.appendIfPresent(`,tls-host=${proxy.sni}`, "sni");
  }
  result.appendIfPresent(`,fast-open=${proxy.tfo}`, "tfo");
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  if (proxy.udp === true) {
    result.append(",udp-over-tcp=true");
  }
  result.appendIfPresent(
    `,server_check_url=${proxy["test-url"]}`,
    "test-url"
  );
  result.append(`,tag=${proxy.name}`);
  return result.toString();
}
function needTls(proxy) {
  return proxy.tls;
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/shadowrocket.js
function Shadowrocket_Producer() {
  const type = "ALL";
  const produce2 = (proxies, type2, opts = {}) => {
    const list = proxies.filter((proxy) => {
      if (opts["include-unsupported-proxy"]) return true;
      if (!supportsShadowsocksV2rayPluginMode(proxy, [
        "websocket",
        "quic",
        "http2",
        "mkcp",
        "grpc"
      ])) {
        return false;
      } else if (proxy.type === "snell" && ![1, 2, 3, 4, 5, 6].includes(proxy.version)) {
        return false;
      } else if (hasShadowrocketSnellShadowTlsObfsConflict(proxy)) {
        app_default.error(
          `Platform Shadowrocket does not support Snell shadow-tls with obfs for proxy ${proxy.name}. Proxy has been filtered.`
        );
        return false;
      } else if ([
        "tailscale",
        "sudoku",
        "naive",
        "openvpn",
        "gost-relay",
        "shadowquic",
        "zerotier",
        "masque-surge",
        "easytier",
        "tsubasa"
      ].includes(proxy.type)) {
        return false;
      } else if (["xhttp"].includes(proxy.network)) {
        app_default.warn(
          `VLESS XHTTP \u7ED3\u6784\u590D\u6742, Shadowrocket \u53EF\u80FD\u65E0\u6CD5\u5B8C\u5168\u517C\u5BB9`
        );
        return true;
      }
      return true;
    }).map((proxy) => {
      restoreShadowTLSProxyOpts(proxy);
      if (proxy.type === "vmess") {
        if (isPresent2(proxy, "aead")) {
          if (proxy.aead) {
            proxy.alterId = 0;
          }
          delete proxy.aead;
        }
        if (isPresent2(proxy, "sni")) {
          proxy.servername = proxy.sni;
          delete proxy.sni;
        }
        proxy.cipher = normalizeVmessSecurity(proxy.cipher);
      } else if (proxy.type === "tuic") {
        if (isPresent2(proxy, "alpn")) {
          proxy.alpn = Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn];
        }
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
        }
        if ((!proxy.token || proxy.token.length === 0) && !isPresent2(proxy, "version")) {
          proxy.version = 5;
        }
      } else if (proxy.type === "hysteria") {
        if (isPresent2(proxy, "auth_str") && !isPresent2(proxy, "auth-str")) {
          proxy["auth-str"] = proxy["auth_str"];
        }
        if (isPresent2(proxy, "alpn")) {
          proxy.alpn = Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn];
        }
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
        }
      } else if (proxy.type === "hysteria2") {
        if (isPresent2(proxy, "alpn")) {
          proxy.alpn = Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn];
        }
        if (isPresent2(proxy, "tfo") && !isPresent2(proxy, "fast-open")) {
          proxy["fast-open"] = proxy.tfo;
        }
      } else if (proxy.type === "wireguard") {
        proxy.keepalive = proxy.keepalive ?? proxy["persistent-keepalive"];
        proxy["persistent-keepalive"] = proxy.keepalive;
        proxy["preshared-key"] = proxy["preshared-key"] ?? proxy["pre-shared-key"];
        proxy["pre-shared-key"] = proxy["preshared-key"];
        proxy.ip = getWireGuardAddressWithCIDR(proxy, "ipv4");
        proxy.ipv6 = getWireGuardAddressWithCIDR(proxy, "ipv6");
      } else if (proxy.type === "snell") {
        if (proxy.version < 3) {
          delete proxy.udp;
        }
        if (proxy.plugin === "shadow-tls" && proxy["plugin-opts"]) {
          proxy["obfs-opts"] = {
            mode: "shadow-tls",
            host: proxy["plugin-opts"].host,
            password: proxy["plugin-opts"].password,
            version: proxy["plugin-opts"].version
          };
          if (proxy["plugin-opts"].alpn) {
            proxy["obfs-opts"].alpn = proxy["plugin-opts"].alpn;
          }
          delete proxy.plugin;
          delete proxy["plugin-opts"];
        }
      } else if (proxy.type === "vless") {
        if (isPresent2(proxy, "sni")) {
          proxy.servername = proxy.sni;
          delete proxy.sni;
        }
      } else if (proxy.type === "ss") {
        if (isShadowsocksOverTls(proxy)) {
          if (isPresent2(proxy, "sni")) {
            proxy.servername = proxy.sni;
          }
        }
      } else if (["anytls"].includes(proxy.type) && proxy.reuse != null && !proxy.reuse) {
        proxy["disable-reuse"] = true;
        delete proxy.reuse;
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "http") {
        let httpPath = proxy["http-opts"]?.path;
        if (isPresent2(proxy, "http-opts.path") && !Array.isArray(httpPath)) {
          proxy["http-opts"].path = [httpPath];
        }
        let httpHost = proxy["http-opts"]?.headers?.Host;
        if (isPresent2(proxy, "http-opts.headers.Host") && !Array.isArray(httpHost)) {
          proxy["http-opts"].headers.Host = [httpHost];
        }
      }
      if (["vmess", "vless"].includes(proxy.type) && proxy.network === "h2") {
        let path = proxy["h2-opts"]?.path;
        if (isPresent2(proxy, "h2-opts.path") && Array.isArray(path)) {
          proxy["h2-opts"].path = path[0];
        }
        let host = proxy["h2-opts"]?.host ?? proxy["h2-opts"]?.headers?.host ?? proxy["h2-opts"]?.headers?.Host;
        if (isPresent2(proxy, "h2-opts.host") || isPresent2(proxy, "h2-opts.headers.host") || isPresent2(proxy, "h2-opts.headers.Host")) {
          proxy["h2-opts"].host = Array.isArray(host) ? host : [host];
        }
        if (proxy["h2-opts"]?.headers) {
          delete proxy["h2-opts"].headers.host;
          delete proxy["h2-opts"].headers.Host;
          if (Object.keys(proxy["h2-opts"].headers).length === 0) {
            delete proxy["h2-opts"].headers;
          }
        }
      }
      if (["ws"].includes(proxy.network)) {
        const networkOptsKey = `${proxy.network}-opts`;
        proxy[networkOptsKey] = proxy[networkOptsKey] || {};
        if (!proxy[networkOptsKey].path) {
          proxy[networkOptsKey].path = "/";
        }
        normalizeWebSocketEarlyDataPath(proxy[networkOptsKey]);
      }
      if (proxy["plugin-opts"]?.tls) {
        if (isPresent2(proxy, "skip-cert-verify")) {
          proxy["plugin-opts"]["skip-cert-verify"] = proxy["plugin-opts"]["skip-cert-verify"] || proxy["skip-cert-verify"];
        }
      }
      if ([
        "trojan",
        "tuic",
        "hysteria",
        "hysteria2",
        "juicity",
        "anytls",
        "trusttunnel",
        "naive"
      ].includes(proxy.type)) {
        delete proxy.tls;
      }
      if (proxy["tls-fingerprint"]) {
        proxy.fingerprint = proxy["tls-fingerprint"];
      }
      delete proxy["tls-fingerprint"];
      if (proxy["underlying-proxy"]) {
        proxy["dialer-proxy"] = proxy["underlying-proxy"];
      }
      delete proxy["underlying-proxy"];
      if (isPresent2(proxy, "tls") && typeof proxy.tls !== "boolean") {
        delete proxy.tls;
      }
      delete proxy.subName;
      delete proxy.collectionName;
      delete proxy.id;
      delete proxy.resolved;
      delete proxy["no-resolve"];
      delete proxy["ip-cidr"];
      delete proxy["ipv6-cidr"];
      if (type2 !== "internal") {
        for (const key in proxy) {
          if (proxy[key] == null || /^_/i.test(key)) {
            delete proxy[key];
          }
        }
        deleteHttpUpgradeEarlyDataMetadata(
          proxy[`${proxy.network}-opts`]
        );
      }
      if (["grpc"].includes(proxy.network) && proxy[`${proxy.network}-opts`]) {
        delete proxy[`${proxy.network}-opts`]["_grpc-type"];
        delete proxy[`${proxy.network}-opts`]["_grpc-authority"];
      }
      return proxy;
    });
    return produceProxyListOutput(list, type2, opts);
  };
  return { type, produce: produce2 };
}
function hasShadowrocketSnellShadowTlsObfsConflict(proxy) {
  return proxy?.type === "snell" && proxy?.plugin === "shadow-tls" && (isPresent2(proxy, "obfs-opts.mode") || isPresent2(proxy, "obfs-opts.host") || isPresent2(proxy, "obfs-opts.path"));
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/surfboard.js
import _7 from "lodash";
var targetPlatform5 = "Surfboard";
function hasNonBlankValue2(value) {
  return value != null && `${value}`.trim().length > 0;
}
function appendTlsProxyParams2(result, proxy, enabled = true) {
  if (!enabled) {
    return;
  }
  const fingerprint = String(proxy["tls-fingerprint"]);
  result.appendIfPresent(
    `,server-cert-fingerprint-sha256=${fingerprint.includes(",") ? quoteProxyValue(fingerprint) : fingerprint}`,
    "tls-fingerprint"
  );
  result.appendIfPresent(`,sni=${quoteProxyValue(proxy.sni)}`, "sni");
  result.appendIfPresent(
    `,skip-cert-verify=${proxy["skip-cert-verify"]}`,
    "skip-cert-verify"
  );
}
function Surfboard_Producer() {
  const produce2 = (proxy) => {
    if (proxy.type !== "vless" && proxy.network === "ws" && proxy["ws-opts"]?.["v2ray-http-upgrade"]) {
      throw new Error(
        `Platform ${targetPlatform5} does not support network ${proxy.network} with http upgrade`
      );
    }
    switch (proxy.type) {
      case "ss":
        return shadowsocks4(proxy);
      case "trojan":
        return trojan4(proxy);
      case "vmess":
        return vmess3(proxy);
      case "vless":
        return vless4(proxy);
      case "http":
        return http4(proxy);
      case "h2-connect":
        return h2Connect2(proxy);
      case "snell":
        return snell3(proxy);
      case "tuic":
        return tuic2(proxy);
      case "socks5":
        return socks54(proxy);
      case "hysteria2":
        return hysteria24(proxy);
      case "wireguard-surge":
        return wireguard3(proxy);
    }
    if (proxy.type === "anytls") {
      if (proxy.network && (!["tcp"].includes(proxy.network) || ["tcp"].includes(proxy.network) && proxy["reality-opts"])) {
        throw new Error(
          `Platform ${targetPlatform5} does not support proxy type ${proxy.type} with network or REALITY`
        );
      }
      return anytls4(proxy);
    }
    throw new Error(
      `Platform ${targetPlatform5} does not support proxy type: ${proxy.type}`
    );
  };
  return { produce: produce2 };
}
function tuic2(proxy) {
  if (proxy.token?.length) {
    throw new Error(
      `Platform ${targetPlatform5} does not support proxy type ${proxy.type} v4`
    );
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=tuic-v5,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,uuid=${proxy.uuid}`, "uuid");
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  if (hasNonBlankValue2(proxy.alpn)) {
    result.append(
      `,alpn="${Array.isArray(proxy.alpn) ? proxy.alpn.join(",") : proxy.alpn}"`
    );
  }
  if (hasNonBlankValue2(proxy.ports)) {
    result.append(
      `,port-hopping="${String(proxy.ports).replace(/,/g, ";")}"`
    );
  }
  if (hasNonBlankValue2(proxy["hop-interval"])) {
    result.append(`,port-hopping-interval=${proxy["hop-interval"]}`);
  }
  appendTlsProxyParams2(result, proxy);
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  return result.toString();
}
function hysteria24(proxy) {
  if ((proxy.obfs || proxy["obfs-password"]) && !["salamander", "gecko"].includes(proxy.obfs)) {
    throw new Error(
      "Surfboard Hysteria2 supports Salamander and Gecko obfs"
    );
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=hysteria2,${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  if (hasNonBlankValue2(proxy.ports)) {
    result.append(
      `,port-hopping="${String(proxy.ports).replace(/,/g, ";")}"`
    );
  }
  if (hasNonBlankValue2(proxy["hop-interval"])) {
    result.append(`,port-hopping-interval=${proxy["hop-interval"]}`);
  }
  if (proxy["obfs-password"]) {
    result.append(
      `,${proxy.obfs}-password=${quoteProxyValue(
        proxy["obfs-password"]
      )}`
    );
  }
  appendTlsProxyParams2(result, proxy);
  result.appendIfPresent(
    `,download-bandwidth=${`${proxy["down"]}`.match(/\d+/)?.[0] || 0}`,
    "down"
  );
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function anytls4(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  appendTlsProxyParams2(result, proxy);
  result.appendIfPresent(`,tfo=${proxy.tfo}`, "tfo");
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(`,reuse=${proxy["reuse"]}`, "reuse");
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function snell3(proxy) {
  const version = Number(proxy.version ?? 1);
  if (![1, 2, 3, 4, 5, 6].includes(version)) {
    throw new Error(
      `Platform ${targetPlatform5} does not support snell version ${proxy.version}`
    );
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,version=${version}`, "version");
  result.appendIfPresent(`,psk=${quoteSnellPsk(proxy.psk)}`, "psk");
  if (version === 6) {
    if (proxy.obfs || proxy.plugin || !_7.isEmpty(proxy["obfs-opts"])) {
      throw new Error("Surfboard Snell v6 does not support obfs");
    }
    if (!isValidSnellV6Psk(proxy.psk)) {
      throw new Error("Snell v6 PSK must be 12 to 255 UTF-8 bytes");
    }
    const mode = normalizeSnellV6Mode(proxy.mode);
    if (mode) result.append(`,mode=${mode}`);
  } else {
    result.appendIfPresent(
      `,obfs=${proxy["obfs-opts"]?.mode}`,
      "obfs-opts.mode"
    );
    result.appendIfPresent(
      `,obfs-host=${proxy["obfs-opts"]?.host}`,
      "obfs-opts.host"
    );
    result.appendIfPresent(
      `,obfs-uri=${proxy["obfs-opts"]?.path}`,
      "obfs-opts.path"
    );
  }
  result.appendIfPresent(`,tfo=${proxy.tfo}`, "tfo");
  if (version >= 3) {
    result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  }
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  result.appendIfPresent(
    `,underlying-proxy=${quoteProxyValue(proxy["underlying-proxy"])}`,
    "underlying-proxy"
  );
  const line = result.toString();
  if (/[\r\n]/.test(line)) {
    throw new Error("Surfboard Snell proxy contains a line break");
  }
  return line;
}
function shadowsocks4(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  if (![
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "rc4",
    "rc4-md5",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "bf-cfb",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm"
  ].includes(proxy.cipher)) {
    throw new Error(`cipher ${proxy.cipher} is not supported`);
  }
  result.append(`,encrypt-method=${proxy.cipher}`);
  result.appendIfPresent(`,password="${proxy.password}"`, "password");
  if (isPresent2(proxy, "plugin")) {
    if (proxy.plugin === "obfs") {
      result.append(`,obfs=${proxy["plugin-opts"].mode}`);
      result.appendIfPresent(
        `,obfs-host=${proxy["plugin-opts"].host}`,
        "plugin-opts.host"
      );
      result.appendIfPresent(
        `,obfs-uri=${proxy["plugin-opts"].path}`,
        "plugin-opts.path"
      );
    } else {
      throw new Error(`plugin ${proxy.plugin} is not supported`);
    }
  }
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function trojan4(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,password=${proxy.password}`, "password");
  handleTransport2(result, proxy);
  result.appendIfPresent(`,tls=${proxy.tls}`, "tls");
  appendTlsProxyParams2(result, proxy);
  result.appendIfPresent(`,tfo=${proxy.tfo}`, "tfo");
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function vmess3(proxy) {
  const cipher = String(proxy.cipher ?? "").trim().toLowerCase();
  const encryptMethod = formatSurgeVmessEncryptMethod(cipher);
  if (cipher && cipher !== VMESS_SECURITY_AUTO && !encryptMethod) {
    throw new Error(`Surfboard does not support VMess cipher ${cipher}`);
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=${proxy.type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,username=${proxy.uuid}`, "uuid");
  if (encryptMethod) result.append(`,encrypt-method=${encryptMethod}`);
  handleTransport2(result, proxy);
  if (isPresent2(proxy, "aead")) {
    result.append(`,vmess-aead=${proxy.aead}`);
  } else {
    result.append(`,vmess-aead=${proxy.alterId === 0}`);
  }
  result.appendIfPresent(`,tls=${proxy.tls}`, "tls");
  appendTlsProxyParams2(result, proxy, Boolean(proxy.tls));
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function vless4(proxy) {
  if (!hasNonBlankValue2(proxy.uuid)) {
    throw new Error("VLESS username is missing");
  }
  if (proxy.flow && !["xtls-rprx-vision", "xtls-rprx-vision-udp443"].includes(proxy.flow)) {
    throw new Error("Unsupported VLESS flow");
  }
  if (!supportsVlessTransportSecurity(proxy)) {
    throw new Error("Unsupported VLESS transport, TLS or flow combination");
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=vless,${proxy.server},${proxy.port}`);
  const append = (key, value) => {
    if (value == null) return;
    const text = String(value);
    const param = !text || /[,;"'\s\\]/.test(text) ? quoteProxyValue(text) : text;
    result.append(`,${key}=${param}`);
  };
  append("username", proxy.uuid);
  const network = proxy.network ?? "tcp";
  if (network === "ws") {
    const ws = proxy["ws-opts"];
    append("ws", true);
    if (ws?.["v2ray-http-upgrade"]) append("ws-http-upgrade", true);
    append("ws-path", ws?.path);
    append(
      "ws-headers",
      formatVlessHeaders(Object.entries(ws?.headers ?? {}))
    );
  } else if (network === "grpc") {
    const grpc = proxy["grpc-opts"];
    append("grpc", true);
    append("grpc-service-name", grpc?.["grpc-service-name"]);
    append("grpc-mode", grpc?.["_grpc-type"]);
    append("grpc-authority", grpc?.["_grpc-authority"]);
  } else if (network === "xhttp") {
    const xhttp = proxy["xhttp-opts"];
    if (xhttp?.["download-settings"]) {
      throw new Error("VLESS XHTTP download-settings are unsupported");
    }
    append("xhttp", true);
    const headers = Object.entries(xhttp?.headers ?? {});
    const host = xhttp?.host ?? headers.find(([key]) => /^host$/i.test(key))?.[1];
    for (const [key, field] of Object.entries(SURGE_XHTTP_FIELDS)) {
      append(`xhttp-${key}`, key === "host" ? host : _7.get(xhttp, field));
    }
    append(
      "xhttp-headers",
      formatVlessHeaders(headers.filter(([key]) => !/^host$/i.test(key)))
    );
  } else if (!["tcp", "raw", "none"].includes(network)) {
    throw new Error(`VLESS network ${network} is unsupported`);
  }
  if (proxy.flow) append("flow", proxy.flow);
  if (proxy.encryption) append("encryption", proxy.encryption);
  const reality = proxy["reality-opts"];
  if (reality) {
    append("reality-public-key", reality["public-key"]);
    append("reality-short-id", reality["short-id"]);
  } else {
    append("tls", proxy.tls);
    if (proxy.tls) {
      append("server-cert-fingerprint-sha256", proxy["tls-fingerprint"]);
      append("server-cert-verify-name", proxy["name-cert-verify"]);
      append("skip-cert-verify", proxy["skip-cert-verify"]);
    }
  }
  if (proxy.tls || reality) {
    append("sni", proxy.sni);
    if (hasNonBlankValue2(proxy.alpn)) append("alpn", proxy.alpn);
  }
  append("udp-relay", proxy.udp);
  append("block-quic", proxy["block-quic"]);
  append("underlying-proxy", proxy["underlying-proxy"]);
  const line = result.toString();
  if (/[\r\n]/.test(line))
    throw new Error("VLESS proxy contains a line break");
  return line;
}
function formatVlessHeaders(headers) {
  const entries = [];
  for (const [key, value] of headers) {
    if (value == null) continue;
    const text = String(value);
    if (key.includes("|") || text.includes("|")) {
      throw new Error('VLESS header names and values cannot contain "|"');
    }
    entries.push(`${key}:${text}`);
  }
  return entries.join("|") || void 0;
}
function http4(proxy) {
  const result = new Result(proxy);
  const type = proxy.tls ? "https" : "http";
  result.append(`${proxy.name}=${type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,${proxy.username}`, "username");
  result.appendIfPresent(`,${proxy.password}`, "password");
  appendTlsProxyParams2(result, proxy, Boolean(proxy.tls));
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function h2Connect2(proxy) {
  if (proxy.plugin) {
    throw new Error("Surfboard HTTP/2 CONNECT does not support plugins");
  }
  if (proxy.username == null !== (proxy.password == null)) {
    throw new Error(
      "HTTP/2 CONNECT authentication requires both username and password"
    );
  }
  const result = new Result(proxy);
  result.append(`${proxy.name}=h2-connect,${proxy.server},${proxy.port}`);
  result.appendIfPresent(
    `,username=${quoteProxyValue(proxy.username)}`,
    "username"
  );
  result.appendIfPresent(
    `,password=${quoteProxyValue(proxy.password)}`,
    "password"
  );
  const headers = Object.entries(proxy.headers ?? {}).filter(([, value]) => value != null).map(([key, value]) => {
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(key) || // HTAB is allowed within HTTP field values.
    // eslint-disable-next-line no-control-regex
    /[;\x00-\x08\x0a-\x1f\x7f]/.test(String(value))) {
      throw new Error("Invalid HTTP/2 CONNECT header name or value");
    }
    return `${key}:${value}`;
  });
  if (headers.length) {
    result.append(`,headers=${quoteProxyValue(headers.join(";"))}`);
  }
  if (isPresent2(proxy, "max-streams")) {
    const maxStreams = Number(String(proxy["max-streams"]));
    if (!Number.isSafeInteger(maxStreams) || maxStreams < 1) {
      throw new Error(
        "HTTP/2 CONNECT max-streams must be a positive integer"
      );
    }
    result.append(`,max-streams=${maxStreams}`);
  }
  appendTlsProxyParams2(result, proxy);
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  if (["auto", "on", "off"].includes(proxy["block-quic"])) {
    result.append(`,block-quic=${proxy["block-quic"]}`);
  }
  result.appendIfPresent(
    `,underlying-proxy=${quoteProxyValue(proxy["underlying-proxy"])}`,
    "underlying-proxy"
  );
  const line = result.toString();
  if (/[\r\n]/.test(line)) {
    throw new Error("HTTP/2 CONNECT proxy contains a line break");
  }
  return line;
}
function socks54(proxy) {
  const result = new Result(proxy);
  const type = proxy.tls ? "socks5-tls" : "socks5";
  result.append(`${proxy.name}=${type},${proxy.server},${proxy.port}`);
  result.appendIfPresent(`,${proxy.username}`, "username");
  result.appendIfPresent(`,${proxy.password}`, "password");
  appendTlsProxyParams2(result, proxy, Boolean(proxy.tls));
  result.appendIfPresent(`,udp-relay=${proxy.udp}`, "udp");
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function wireguard3(proxy) {
  const result = new Result(proxy);
  result.append(`${proxy.name}=wireguard`);
  result.appendIfPresent(
    `,section-name=${proxy["section-name"]}`,
    "section-name"
  );
  result.appendIfPresent(`,block-quic=${proxy["block-quic"]}`, "block-quic");
  return result.toString();
}
function handleTransport2(result, proxy) {
  if (isPresent2(proxy, "network")) {
    if (proxy.network === "ws") {
      result.append(`,ws=true`);
      if (isPresent2(proxy, "ws-opts")) {
        result.appendIfPresent(
          `,ws-path=${proxy["ws-opts"].path}`,
          "ws-opts.path"
        );
        if (isPresent2(proxy, "ws-opts.headers")) {
          const headers = proxy["ws-opts"].headers;
          const value = Object.keys(headers).map((k) => {
            let v = headers[k];
            if (["Host"].includes(k)) {
              v = `"${v}"`;
            }
            return `${k}:${v}`;
          }).join("|");
          if (isNotBlank(value)) {
            result.append(`,ws-headers=${value}`);
          }
        }
      }
    } else if (["tcp"].includes(proxy.network) && proxy["reality-opts"]) {
      throw new Error(`reality is unsupported`);
    } else if (!["tcp"].includes(proxy.network)) {
      throw new Error(`network ${proxy.network} is unsupported`);
    }
  }
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/sing-box.js
var import_buffer7 = __toESM(require_buffer());
var ipVersions4 = {
  ipv4: "ipv4_only",
  ipv6: "ipv6_only",
  "v4-only": "ipv4_only",
  "v6-only": "ipv6_only",
  "ipv4-prefer": "prefer_ipv4",
  "ipv6-prefer": "prefer_ipv6",
  "prefer-v4": "prefer_ipv4",
  "prefer-v6": "prefer_ipv6"
};
var ipVersionParser = (proxy, parsedProxy) => {
  const strategy = ipVersions4[proxy["ip-version"]];
  if (proxy._dns_server && strategy) {
    parsedProxy.domain_resolver = {
      server: proxy._dns_server,
      strategy
    };
  }
};
var domainResolverParser = (proxy, parsedProxy) => {
  if (!proxy._domain_resolver) {
    return;
  }
  if (typeof proxy._domain_resolver === "string") {
    parsedProxy.domain_resolver = {
      ...parsedProxy.domain_resolver ?? {},
      server: proxy._domain_resolver
    };
  } else {
    parsedProxy.domain_resolver = {
      ...parsedProxy.domain_resolver ?? {},
      ...proxy._domain_resolver
    };
  }
};
var hasControlHTTPClient = (proxy) => {
  const value = proxy["control-http-client"];
  if (value === void 0 || value === null) return false;
  if (typeof value === "string") return value.trim() !== "";
  if (isPlainObject(value)) {
    return Object.values(value).some(
      (item) => item !== void 0 && item !== null && item !== ""
    );
  }
  return true;
};
var detourParser = (proxy, parsedProxy) => {
  parsedProxy.detour = proxy["dialer-proxy"] || proxy.detour;
};
var networkParser = (proxy, parsedProxy) => {
  if (["tcp", "udp"].includes(proxy._network)) {
    parsedProxy.network = proxy._network;
    return;
  }
  if (proxy.udp === false) {
    parsedProxy.network = "tcp";
  }
};
var udpOverTcpParser = (proxy, parsedProxy) => {
  const { udp, uot, version } = getUdpOverTcpOptions(proxy);
  if (!uot || proxy.type === "naive" && udp !== true) return;
  parsedProxy.udp_over_tcp = {
    enabled: true,
    version: version === 2 ? 2 : 1
  };
};
var tfoParser = (proxy, parsedProxy) => {
  parsedProxy.tcp_fast_open = false;
  if (proxy.tfo) parsedProxy.tcp_fast_open = true;
  if (proxy.tcp_fast_open) parsedProxy.tcp_fast_open = true;
  if (proxy["tcp-fast-open"]) parsedProxy.tcp_fast_open = true;
  if (!parsedProxy.tcp_fast_open) delete parsedProxy.tcp_fast_open;
};
var smuxParser = (smux, proxy) => {
  if (!smux || !smux.enabled) return;
  proxy.multiplex = { enabled: true };
  proxy.multiplex.protocol = smux.protocol;
  if (smux["max-connections"])
    proxy.multiplex.max_connections = parseInt(
      `${smux["max-connections"]}`,
      10
    );
  if (smux["max-streams"])
    proxy.multiplex.max_streams = parseInt(`${smux["max-streams"]}`, 10);
  if (smux["min-streams"])
    proxy.multiplex.min_streams = parseInt(`${smux["min-streams"]}`, 10);
  if (smux.padding) proxy.multiplex.padding = true;
  if (smux["brutal-opts"]?.up || smux["brutal-opts"]?.down) {
    proxy.multiplex.brutal = {
      enabled: true
    };
    if (smux["brutal-opts"]?.up)
      proxy.multiplex.brutal.up_mbps = parseInt(
        `${smux["brutal-opts"]?.up}`,
        10
      );
    if (smux["brutal-opts"]?.down)
      proxy.multiplex.brutal.down_mbps = parseInt(
        `${smux["brutal-opts"]?.down}`,
        10
      );
  }
};
var wsParser = (proxy, parsedProxy) => {
  const transport = { type: "ws", headers: {} };
  if (proxy["ws-opts"]) {
    const {
      path: wsPath = "",
      headers: wsHeaders = {},
      "max-early-data": max_early_data,
      "early-data-header-name": early_data_header_name
    } = proxy["ws-opts"];
    transport.early_data_header_name = early_data_header_name;
    transport.max_early_data = max_early_data ? parseInt(max_early_data, 10) : void 0;
    if (wsPath !== "") transport.path = `${wsPath}`;
    if (Object.keys(wsHeaders).length > 0) {
      const headers = {};
      for (const key of Object.keys(wsHeaders)) {
        let value = wsHeaders[key];
        if (value === "") continue;
        if (!Array.isArray(value)) value = [`${value}`];
        if (value.length > 0) headers[key] = value;
      }
      const { Host: wsHost } = headers;
      if (wsHost.length === 1)
        for (const item of `Host:${wsHost[0]}`.split("\n")) {
          const [key, value] = item.split(":");
          if (value.trim() === "") continue;
          headers[key.trim()] = value.trim().split(",");
        }
      transport.headers = headers;
    }
  }
  if (proxy["ws-headers"]) {
    const headers = {};
    for (const key of Object.keys(proxy["ws-headers"])) {
      let value = proxy["ws-headers"][key];
      if (value === "") continue;
      if (!Array.isArray(value)) value = [`${value}`];
      if (value.length > 0) headers[key] = value;
    }
    const { Host: wsHost } = headers;
    if (wsHost.length === 1)
      for (const item of `Host:${wsHost[0]}`.split("\n")) {
        const [key, value] = item.split(":");
        if (value.trim() === "") continue;
        headers[key.trim()] = value.trim().split(",");
      }
    for (const key of Object.keys(headers))
      transport.headers[key] = headers[key];
  }
  if (proxy["ws-path"] && proxy["ws-path"] !== "")
    transport.path = `${proxy["ws-path"]}`;
  if (transport.path) {
    const { value: ed, parsed: maxEarlyData } = getSafeIntegerPathQueryParam(transport.path, "ed");
    if (ed !== "") {
      transport.path = extractPathQueryParam(transport.path, "ed").path;
      transport.early_data_header_name = "Sec-WebSocket-Protocol";
      transport.max_early_data = maxEarlyData;
    }
  }
  if (parsedProxy.tls.insecure)
    parsedProxy.tls.server_name = transport.headers.Host[0];
  if (proxy["ws-opts"] && proxy["ws-opts"]["v2ray-http-upgrade"]) {
    transport.type = "httpupgrade";
    if (transport.headers.Host) {
      transport.host = transport.headers.Host[0];
      delete transport.headers.Host;
    }
    if (transport.max_early_data) delete transport.max_early_data;
    if (transport.early_data_header_name)
      delete transport.early_data_header_name;
  }
  for (const key of Object.keys(transport.headers)) {
    const value = transport.headers[key];
    if (value.length === 1) transport.headers[key] = value[0];
  }
  parsedProxy.transport = transport;
};
var h1Parser = (proxy, parsedProxy) => {
  const transport = { type: "http", headers: {} };
  if (proxy["http-opts"]) {
    const {
      method = "",
      path: h1Path = "",
      headers: h1Headers = {}
    } = proxy["http-opts"];
    if (method !== "") transport.method = method;
    if (Array.isArray(h1Path)) {
      transport.path = `${h1Path[0]}`;
    } else if (h1Path !== "") transport.path = `${h1Path}`;
    for (const key of Object.keys(h1Headers)) {
      let value = h1Headers[key];
      if (value === "") continue;
      if (key.toLowerCase() === "host") {
        let host = value;
        if (!Array.isArray(host))
          host = `${host}`.split(",").map((i) => i.trim());
        if (host.length > 0) transport.host = host;
        continue;
      }
      if (!Array.isArray(value))
        value = `${value}`.split(",").map((i) => i.trim());
      if (value.length > 0) transport.headers[key] = value;
    }
  }
  if (proxy["http-host"] && proxy["http-host"] !== "") {
    let host = proxy["http-host"];
    if (!Array.isArray(host))
      host = `${host}`.split(",").map((i) => i.trim());
    if (host.length > 0) transport.host = host;
  }
  if (proxy["http-path"] && proxy["http-path"] !== "") {
    const path = proxy["http-path"];
    if (Array.isArray(path)) {
      transport.path = `${path[0]}`;
    } else if (path !== "") transport.path = `${path}`;
  }
  if (parsedProxy.tls.insecure)
    parsedProxy.tls.server_name = transport.host[0];
  if (transport.host?.length === 1) transport.host = transport.host[0];
  for (const key of Object.keys(transport.headers)) {
    const value = transport.headers[key];
    if (value.length === 1) transport.headers[key] = value[0];
  }
  parsedProxy.transport = transport;
};
var h2Parser = (proxy, parsedProxy) => {
  const transport = { type: "http" };
  if (proxy["h2-opts"]) {
    let { host = "", path = "" } = proxy["h2-opts"];
    if (path !== "") transport.path = `${path}`;
    if (host !== "") {
      if (!Array.isArray(host))
        host = `${host}`.split(",").map((i) => i.trim());
      if (host.length > 0) transport.host = host;
    }
  }
  if (proxy["h2-host"] && proxy["h2-host"] !== "") {
    let host = proxy["h2-host"];
    if (!Array.isArray(host))
      host = `${host}`.split(",").map((i) => i.trim());
    if (host.length > 0) transport.host = host;
  }
  if (proxy["h2-path"] && proxy["h2-path"] !== "")
    transport.path = `${proxy["h2-path"]}`;
  parsedProxy.tls.enabled = true;
  if (parsedProxy.tls.insecure)
    parsedProxy.tls.server_name = transport.host[0];
  if (transport.host.length === 1) transport.host = transport.host[0];
  parsedProxy.transport = transport;
};
var grpcParser = (proxy, parsedProxy) => {
  const transport = { type: "grpc" };
  if (proxy["grpc-opts"]) {
    const serviceName = proxy["grpc-opts"]["grpc-service-name"];
    if (serviceName != null && serviceName !== "")
      transport.service_name = `${serviceName}`;
  }
  parsedProxy.transport = transport;
};
var normalizePemLines = (value, label) => {
  const items = Array.isArray(value) ? value : [value];
  const lines = [];
  for (const item of items) {
    const normalized = `${item}`.trim().replace(/\\r\\n/g, "\n").replace(/\\n/g, "\n");
    if (normalized === "") continue;
    for (const line of normalized.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed !== "") lines.push(trimmed);
    }
  }
  if (lines.length === 0) return void 0;
  if (lines.some((line) => /^-----BEGIN [A-Za-z0-9 -]+-----$/.test(line))) {
    return lines;
  }
  return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`];
};
var singBoxUtlsFingerprints = [
  "chrome",
  "firefox",
  "edge",
  "safari",
  "360",
  "qq",
  "ios",
  "android",
  "random",
  "randomized"
];
var getSingBoxUtlsFingerprint = (value) => {
  const fingerprint = `${value || ""}`.trim().toLowerCase();
  if (singBoxUtlsFingerprints.includes(fingerprint)) return fingerprint;
};
var tlsCertificateParser = (proxy, parsedProxy) => {
  const tls = parsedProxy.tls;
  if (proxy.type === "naive" && /-----BEGIN CERTIFICATE-----/.test(proxy.ca)) {
    tls.certificate = [proxy.ca];
  } else if (proxy.ca) tls.certificate_path = `${proxy.ca}`;
  if (proxy.ca_str) tls.certificate = [proxy.ca_str];
  if (proxy["ca-str"]) tls.certificate = [proxy["ca-str"]];
  if (proxy._certificate) tls.certificate = proxy._certificate;
  if (proxy._certificate_path) tls.certificate_path = proxy._certificate_path;
  if (tls.reality?.enabled) {
    if (proxy._certificate_sha256?.length || proxy._certificate_public_key_sha256?.length) {
      app_default.warn(
        `Platform sing-box: certificate_sha256 and certificate_public_key_sha256 are ignored by Reality for proxy ${proxy.name}`
      );
    }
    return;
  }
  if (proxy._certificate_public_key_sha256)
    tls.certificate_public_key_sha256 = proxy._certificate_public_key_sha256;
  const hasCertificate = tls.certificate?.length || tls.certificate_path;
  if (proxy._certificate_sha256 != null) {
    tls.certificate_sha256 = proxy._certificate_sha256;
  } else if ((proxy.fingerprint || proxy["tls-fingerprint"]) && !hasCertificate && !tls.certificate_public_key_sha256?.length) {
    const hex = `${proxy.fingerprint || proxy["tls-fingerprint"]}`.trim().replace(/:/g, "");
    if (!/^[0-9a-f]{64}$/i.test(hex)) {
      throw new Error(
        `Platform sing-box: invalid SHA-256 certificate fingerprint for proxy ${proxy.name}`
      );
    }
    tls.certificate_sha256 = [import_buffer7.Buffer.from(hex, "hex").toString("base64")];
  }
  if (hasCertificate && (tls.certificate_sha256?.length || tls.certificate_public_key_sha256?.length)) {
    throw new Error(
      `Platform sing-box: certificate_sha256 or certificate_public_key_sha256 conflicts with certificate or certificate_path for proxy ${proxy.name}`
    );
  }
};
var tlsParser = (proxy, parsedProxy) => {
  if (proxy.tls) parsedProxy.tls.enabled = true;
  if (proxy.servername && proxy.servername !== "")
    parsedProxy.tls.server_name = proxy.servername;
  if (proxy.peer && proxy.peer !== "")
    parsedProxy.tls.server_name = proxy.peer;
  if (proxy.sni && proxy.sni !== "") parsedProxy.tls.server_name = proxy.sni;
  if (proxy["skip-cert-verify"]) parsedProxy.tls.insecure = true;
  if (proxy.insecure) parsedProxy.tls.insecure = true;
  if (proxy._ech && isPlainObject(proxy._ech)) {
    parsedProxy.tls.ech = proxy._ech;
  } else if (proxy["ech-opts"] && isPlainObject(proxy["ech-opts"])) {
    parsedProxy.tls.ech = parsedProxy.tls.ech || {};
    parsedProxy.tls.ech.enabled = proxy["ech-opts"].enable;
    const echOptsConfig = proxy["ech-opts"].config;
    if (Array.isArray(echOptsConfig) || typeof echOptsConfig === "string") {
      const config = normalizePemLines(echOptsConfig, "ECH CONFIGS");
      if (config) parsedProxy.tls.ech.config = config;
    }
    parsedProxy.tls.ech.query_server_name = proxy["ech-opts"]["query-server-name"];
    parsedProxy.tls.ech.config_path = proxy["ech-opts"]["config-path"];
    parsedProxy.tls.ech.fragment = proxy["ech-opts"]["fragment"];
    parsedProxy.tls.ech.fragment_fallback_delay = proxy["ech-opts"]["fragment-fallback-delay"];
    parsedProxy.tls.ech.record_fragment = proxy["ech-opts"]["record-fragment"];
  }
  if (proxy.type === "naive") {
    tlsCertificateParser(proxy, parsedProxy);
    return;
  }
  if (proxy["disable-sni"]) parsedProxy.tls.disable_sni = true;
  if (typeof proxy.alpn === "string") {
    parsedProxy.tls.alpn = [proxy.alpn];
  } else if (Array.isArray(proxy.alpn)) parsedProxy.tls.alpn = proxy.alpn;
  if (proxy["reality-opts"]) {
    parsedProxy.tls.reality = { enabled: true };
    if (proxy["reality-opts"]["public-key"])
      parsedProxy.tls.reality.public_key = proxy["reality-opts"]["public-key"];
    if (proxy["reality-opts"]["short-id"])
      parsedProxy.tls.reality.short_id = proxy["reality-opts"]["short-id"];
    parsedProxy.tls.utls = { enabled: true };
  }
  if (!["hysteria", "hysteria2", "tuic"].includes(proxy.type) && proxy["client-fingerprint"] && proxy["client-fingerprint"] !== "") {
    const fingerprint = getSingBoxUtlsFingerprint(
      proxy["client-fingerprint"]
    );
    if (fingerprint)
      parsedProxy.tls.utls = {
        ...parsedProxy.tls.utls,
        enabled: true,
        fingerprint
      };
  }
  if (proxy._curve_preferences && Array.isArray(proxy._curve_preferences)) {
    parsedProxy.tls.curve_preferences = proxy._curve_preferences;
  }
  if (proxy["_fragment"]) parsedProxy.tls.fragment = !!proxy["_fragment"];
  if (proxy["_fragment_fallback_delay"])
    parsedProxy.tls.fragment_fallback_delay = proxy["_fragment_fallback_delay"];
  if (proxy["_record_fragment"])
    parsedProxy.tls.record_fragment = !!proxy["_record_fragment"];
  if (proxy["_client_certificate"])
    parsedProxy.tls.client_certificate = proxy["_client_certificate"];
  if (proxy["_client_certificate_path"])
    parsedProxy.tls.client_certificate_path = proxy["_client_certificate_path"];
  if (proxy["_client_key"]) parsedProxy.tls.client_key = proxy["_client_key"];
  if (proxy["_client_key_path"])
    parsedProxy.tls.client_key_path = proxy["_client_key_path"];
  if (!parsedProxy.tls.enabled) {
    delete parsedProxy.tls;
  } else tlsCertificateParser(proxy, parsedProxy);
};
var sshParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "ssh",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10)
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy.username) parsedProxy.user = proxy.username;
  if (proxy.password) parsedProxy.password = proxy.password;
  const privateKey = proxy["private-key"] || proxy.privateKey;
  if (privateKey) {
    parsedProxy[privateKey.includes("PRIVATE KEY") ? "private_key" : "private_key_path"] = privateKey;
  }
  if (proxy["private-key-passphrase"])
    parsedProxy.private_key_passphrase = proxy["private-key-passphrase"];
  if (proxy["server-fingerprint"]) {
    parsedProxy.host_key = [proxy["server-fingerprint"]];
    parsedProxy.host_key_algorithms = [
      proxy["server-fingerprint"].split(" ")[0]
    ];
  }
  if (proxy["host-key"]) parsedProxy.host_key = proxy["host-key"];
  if (proxy["host-key-algorithms"])
    parsedProxy.host_key_algorithms = proxy["host-key-algorithms"];
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var httpParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "http",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    tls: { enabled: false, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy.username) parsedProxy.username = proxy.username;
  if (proxy.password) parsedProxy.password = proxy.password;
  if (proxy.headers) {
    parsedProxy.headers = {};
    for (const k of Object.keys(proxy.headers)) {
      parsedProxy.headers[k] = `${proxy.headers[k]}`;
    }
    if (Object.keys(parsedProxy.headers).length === 0)
      delete parsedProxy.headers;
  }
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  tlsParser(proxy, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var socks5Parser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "socks",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    version: "5"
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy.username) parsedProxy.username = proxy.username;
  if (proxy.password) parsedProxy.password = proxy.password;
  if (proxy.uot) parsedProxy.udp_over_tcp = true;
  if (proxy["udp-over-tcp"]) {
    parsedProxy.udp_over_tcp = {
      enabled: true,
      version: !proxy["udp-over-tcp-version"] || proxy["udp-over-tcp-version"] === 1 ? 1 : 2
    };
  }
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  networkParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var shadowTLSParser = (proxy = {}) => {
  const pluginOpts = getShadowTLSPluginOpts(proxy);
  const ssPart = {
    tag: proxy.name,
    type: "shadowsocks",
    method: proxy.cipher,
    password: proxy.password,
    detour: getShadowTLSTag(proxy)
  };
  udpOverTcpParser(proxy, ssPart);
  networkParser(proxy, ssPart);
  smuxParser(proxy.smux, ssPart);
  return {
    type: "ss-with-st",
    ssPart,
    stPart: shadowTLSOutboundParser(proxy, pluginOpts)
  };
};
var getShadowTLSTag = (proxy = {}) => `${proxy.name}_shadowtls`;
var getShadowTLSPluginOpts = (proxy = {}) => {
  if (proxy.plugin === "shadow-tls" && proxy["plugin-opts"]) {
    return proxy["plugin-opts"];
  }
  if (proxy.type === "snell" && proxy["obfs-opts"]?.mode === "shadow-tls") {
    return {
      host: proxy["obfs-opts"].host,
      password: proxy["obfs-opts"].password,
      version: proxy["obfs-opts"].version,
      alpn: proxy["obfs-opts"].alpn
    };
  }
  return void 0;
};
var normalizeALPN = (alpn) => {
  if (typeof alpn === "string") {
    return alpn.split(",").map((item) => item.trim()).filter((item) => item !== "");
  }
  if (Array.isArray(alpn)) return alpn;
  return void 0;
};
var shadowTLSOutboundParser = (proxy = {}, pluginOpts) => {
  if (!pluginOpts) throw new Error("shadow-tls plugin options are missing");
  const fingerprint = getSingBoxUtlsFingerprint(proxy["client-fingerprint"]);
  const stPart = {
    tag: getShadowTLSTag(proxy),
    type: "shadowtls",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    version: pluginOpts.version,
    password: pluginOpts.password,
    tls: {
      enabled: true,
      server_name: pluginOpts.host
    }
  };
  if (proxy["skip-cert-verify"]) stPart.tls.insecure = true;
  if (fingerprint) {
    stPart.tls.utls = {
      enabled: true,
      fingerprint
    };
  }
  if (stPart.server_port < 0 || stPart.server_port > 65535)
    throw "\u7AEF\u53E3\u503C\u975E\u6CD5";
  const alpn = normalizeALPN(pluginOpts.alpn) ?? normalizeALPN(proxy.alpn);
  if (alpn) stPart.tls.alpn = alpn;
  tlsCertificateParser(proxy, stPart);
  if (proxy["fast-open"] === true) stPart.udp_fragment = true;
  tfoParser(proxy, stPart);
  detourParser(proxy, stPart);
  ipVersionParser(proxy, stPart);
  domainResolverParser(proxy, stPart);
  return stPart;
};
var ssParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "shadowsocks",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    method: proxy.cipher,
    password: proxy.password
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  udpOverTcpParser(proxy, parsedProxy);
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  networkParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  if (proxy.plugin) {
    const optArr = [];
    if (proxy.plugin === "obfs") {
      parsedProxy.plugin = "obfs-local";
      parsedProxy.plugin_opts = "";
      if (proxy["obfs-host"])
        proxy["plugin-opts"].host = proxy["obfs-host"];
      Object.keys(proxy["plugin-opts"]).forEach((k) => {
        switch (k) {
          case "mode":
            optArr.push(`obfs=${proxy["plugin-opts"].mode}`);
            break;
          case "host":
            optArr.push(`obfs-host=${proxy["plugin-opts"].host}`);
            break;
          default:
            optArr.push(`${k}=${proxy["plugin-opts"][k]}`);
            break;
        }
      });
    }
    if (proxy.plugin === "v2ray-plugin") {
      parsedProxy.plugin = "v2ray-plugin";
      if (proxy["ws-host"]) proxy["plugin-opts"].host = proxy["ws-host"];
      if (proxy["ws-path"]) proxy["plugin-opts"].path = proxy["ws-path"];
      Object.keys(proxy["plugin-opts"]).forEach((k) => {
        switch (k) {
          case "tls":
            if (proxy["plugin-opts"].tls) optArr.push("tls");
            break;
          case "host":
            optArr.push(`host=${proxy["plugin-opts"].host}`);
            break;
          case "path":
            optArr.push(`path=${proxy["plugin-opts"].path}`);
            break;
          case "headers":
            optArr.push(
              `headers=${JSON.stringify(
                proxy["plugin-opts"].headers
              )}`
            );
            break;
          case "mux": {
            const mux = normalizePluginMuxValue(
              proxy["plugin-opts"].mux
            );
            if (mux) parsedProxy.multiplex = { enabled: true };
            optArr.push(`mux=${mux}`);
            break;
          }
          default:
            optArr.push(`${k}=${proxy["plugin-opts"][k]}`);
        }
      });
    }
    parsedProxy.plugin_opts = optArr.join(";");
  }
  return parsedProxy;
};
var ssrParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "shadowsocksr",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    method: proxy.cipher,
    password: proxy.password,
    obfs: proxy.obfs,
    protocol: proxy.protocol
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy["obfs-param"]) parsedProxy.obfs_param = proxy["obfs-param"];
  if (proxy["protocol-param"] && proxy["protocol-param"] !== "")
    parsedProxy.protocol_param = proxy["protocol-param"];
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  networkParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var getSnellVersion = (version) => {
  if (version == null) return void 0;
  const normalized = `${version}`.trim();
  if (!/^\d+$/.test(normalized)) return NaN;
  return parseInt(normalized, 10);
};
var snellParser = (proxy = {}, includeUnsupportedProxy = false) => {
  const version = getSnellVersion(proxy.version);
  const shadowTLSPluginOpts = getShadowTLSPluginOpts(proxy);
  const supportedVersions = includeUnsupportedProxy ? [1, 2, 3, 4, 5, 6] : [4, 5, 6];
  if (version != null && (!supportedVersions.includes(version) || Number.isNaN(version))) {
    throw new Error(
      `Platform sing-box does not support snell version ${proxy.version}`
    );
  }
  const outputVersion = !includeUnsupportedProxy && version === 5 ? 4 : version;
  const parsedProxy = {
    tag: proxy.name,
    type: "snell",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    psk: proxy.psk
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (outputVersion != null) parsedProxy.version = outputVersion;
  if (proxy.userkey || proxy._userkey)
    parsedProxy.userkey = proxy.userkey || proxy._userkey;
  if (outputVersion === 6) {
    if (proxy.mode) parsedProxy.mode = proxy.mode;
    if (includeUnsupportedProxy && proxy["quic-proxy-mode"])
      parsedProxy.quic_proxy_mode = !!proxy["quic-proxy-mode"];
  } else {
    if (proxy["obfs-opts"]?.mode && proxy["obfs-opts"].mode !== "shadow-tls")
      parsedProxy.obfs_mode = proxy["obfs-opts"].mode;
    if (proxy["obfs-opts"]?.host && proxy["obfs-opts"]?.mode !== "shadow-tls")
      parsedProxy.obfs_host = proxy["obfs-opts"].host;
  }
  if (proxy.reuse && (version == null || version >= 4))
    parsedProxy.reuse = true;
  networkParser(proxy, parsedProxy);
  if (shadowTLSPluginOpts) {
    parsedProxy.detour = getShadowTLSTag(proxy);
    delete parsedProxy.server;
    delete parsedProxy.server_port;
  } else {
    if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
    tfoParser(proxy, parsedProxy);
    detourParser(proxy, parsedProxy);
    ipVersionParser(proxy, parsedProxy);
    domainResolverParser(proxy, parsedProxy);
  }
  return parsedProxy;
};
var singBoxPacketEncodings = ["", "packetaddr", "xudp"];
var normalizeSingBoxPacketEncoding = (value) => {
  const packetEncoding = `${value}`.trim().toLowerCase();
  if (singBoxPacketEncodings.includes(packetEncoding)) {
    return packetEncoding;
  }
  return void 0;
};
var vmessVlessPacketEncodingParser = (proxy, parsedProxy) => {
  if (proxy["packet-encoding"] != null) {
    const packetEncoding = normalizeSingBoxPacketEncoding(
      proxy["packet-encoding"]
    );
    if (packetEncoding != null)
      parsedProxy.packet_encoding = packetEncoding;
  } else if (proxy.xudp) {
    parsedProxy.packet_encoding = "xudp";
  } else if (proxy["packet-addr"]) {
    parsedProxy.packet_encoding = "packetaddr";
  }
};
var vmessProtocolOptionsParser = (proxy, parsedProxy) => {
  vmessVlessPacketEncodingParser(proxy, parsedProxy);
  if (proxy["global-padding"] != null) {
    parsedProxy.global_padding = !!proxy["global-padding"];
  }
  if (proxy["authenticated-length"] != null) {
    parsedProxy.authenticated_length = !!proxy["authenticated-length"];
  }
};
var vmessParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "vmess",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    uuid: proxy.uuid,
    security: normalizeVmessSecurity(proxy.cipher),
    alter_id: parseInt(`${proxy.alterId}`, 10),
    tls: { enabled: false, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  vmessProtocolOptionsParser(proxy, parsedProxy);
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  if (proxy.network === "ws") wsParser(proxy, parsedProxy);
  if (proxy.network === "h2") h2Parser(proxy, parsedProxy);
  if (proxy.network === "http") h1Parser(proxy, parsedProxy);
  if (proxy.network === "grpc") grpcParser(proxy, parsedProxy);
  networkParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  tlsParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var vlessParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "vless",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    uuid: proxy.uuid,
    tls: { enabled: false, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  vmessVlessPacketEncodingParser(proxy, parsedProxy);
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  if (proxy.flow != null) parsedProxy.flow = proxy.flow;
  if (proxy.network === "ws") wsParser(proxy, parsedProxy);
  if (proxy.network === "h2") h2Parser(proxy, parsedProxy);
  if (proxy.network === "http") h1Parser(proxy, parsedProxy);
  if (proxy.network === "grpc") grpcParser(proxy, parsedProxy);
  networkParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  tlsParser(proxy, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var trojanParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "trojan",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    password: proxy.password,
    tls: { enabled: true, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  if (proxy.network === "grpc") grpcParser(proxy, parsedProxy);
  if (proxy.network === "ws") wsParser(proxy, parsedProxy);
  networkParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  if (isTrojanGrpcH2c(proxy)) {
    delete parsedProxy.tls;
  } else {
    tlsParser(proxy, parsedProxy);
  }
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var naiveParser = (proxy = {}) => {
  const protocol = getNaiveProtocol(proxy);
  if (!["https", "quic"].includes(protocol)) {
    throw new Error(
      `Platform sing-box does not support NaiveProxy protocol ${protocol}`
    );
  }
  const parsedProxy = {
    tag: proxy.name,
    type: "naive",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    tls: { enabled: true, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy.username != null) parsedProxy.username = String(proxy.username);
  if (proxy.password != null) parsedProxy.password = String(proxy.password);
  udpOverTcpParser(proxy, parsedProxy);
  const insecure_concurrency = parseInt(
    `${proxy["insecure-concurrency"]}`,
    10
  );
  if (Number.isInteger(insecure_concurrency) && insecure_concurrency >= 0)
    parsedProxy.insecure_concurrency = insecure_concurrency;
  if (proxy["extra-headers"])
    parsedProxy.extra_headers = parseNaiveHeaders(proxy["extra-headers"]);
  if (protocol === "quic") parsedProxy.quic = true;
  const congestion = String(
    proxy["quic-congestion-control"] ?? proxy["congestion-controller"] ?? ""
  ).trim().toLowerCase();
  if (["bbr", "bbr2", "cubic", "reno"].includes(congestion))
    parsedProxy.quic_congestion_control = congestion;
  if (proxy["stream-receive-window"] != null)
    parsedProxy.stream_receive_window = proxy["stream-receive-window"];
  if (proxy["connection-receive-window"] != null)
    parsedProxy.connection_receive_window = proxy["connection-receive-window"];
  const rotation = proxy["connection-rotation-interval"] ?? proxy["tunnel-timeout"];
  if (rotation != null)
    parsedProxy.connection_rotation_interval = /^\d+$/.test(rotation) ? `${rotation}s` : rotation;
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  tlsParser(proxy, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  if (parsedProxy.tls?.insecure) {
    app_default.info(
      `Platform sing-box: insecure is not supported on naive outbound`
    );
    delete parsedProxy.tls.insecure;
  }
  return parsedProxy;
};
var hysteriaParser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "hysteria",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    disable_mtu_discovery: false,
    tls: { enabled: true, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy["hop-interval"])
    parsedProxy.hop_interval = /^\d+$/.test(proxy["hop-interval"]) ? `${proxy["hop-interval"]}s` : proxy["hop-interval"];
  if (proxy["ports"])
    parsedProxy.server_ports = proxy["ports"].split(/\s*,\s*/).map((p) => {
      const range = p.replace(/\s*-\s*/g, ":");
      return range.includes(":") ? range : `${range}:${range}`;
    });
  if (proxy.auth_str) parsedProxy.auth_str = `${proxy.auth_str}`;
  if (proxy["auth-str"]) parsedProxy.auth_str = `${proxy["auth-str"]}`;
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  const reg = new RegExp("^[0-9]+[ 	]*[KMGT]*[Bb]ps$");
  if (reg.test(`${proxy.up}`) && !`${proxy.up}`.endsWith("Mbps")) {
    parsedProxy.up = `${proxy.up}`;
  } else {
    parsedProxy.up_mbps = parseInt(`${proxy.up}`, 10);
  }
  if (reg.test(`${proxy.down}`) && !`${proxy.down}`.endsWith("Mbps")) {
    parsedProxy.down = `${proxy.down}`;
  } else {
    parsedProxy.down_mbps = parseInt(`${proxy.down}`, 10);
  }
  if (proxy.obfs) parsedProxy.obfs = proxy.obfs;
  if (proxy.recv_window_conn)
    parsedProxy.recv_window_conn = proxy.recv_window_conn;
  if (proxy["recv-window-conn"])
    parsedProxy.recv_window_conn = proxy["recv-window-conn"];
  if (proxy.recv_window) parsedProxy.recv_window = proxy.recv_window;
  if (proxy["recv-window"]) parsedProxy.recv_window = proxy["recv-window"];
  if (proxy.disable_mtu_discovery) {
    if (typeof proxy.disable_mtu_discovery === "boolean") {
      parsedProxy.disable_mtu_discovery = proxy.disable_mtu_discovery;
    } else {
      if (proxy.disable_mtu_discovery === 1)
        parsedProxy.disable_mtu_discovery = true;
    }
  }
  networkParser(proxy, parsedProxy);
  tlsParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var hysteria2Parser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "hysteria2",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    password: proxy.password,
    obfs: {},
    tls: { enabled: true, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy["hop-interval"])
    parsedProxy.hop_interval = /^\d+$/.test(proxy["hop-interval"]) ? `${proxy["hop-interval"]}s` : proxy["hop-interval"];
  if (proxy["ports"])
    parsedProxy.server_ports = proxy["ports"].split(/\s*,\s*/).map((p) => {
      const range = p.replace(/\s*-\s*/g, ":");
      return range.includes(":") ? range : `${range}:${range}`;
    });
  if (proxy.up) parsedProxy.up_mbps = parseInt(`${proxy.up}`, 10);
  if (proxy.down) parsedProxy.down_mbps = parseInt(`${proxy.down}`, 10);
  if (["salamander", "gecko"].includes(proxy.obfs))
    parsedProxy.obfs.type = proxy.obfs;
  if (proxy.obfs === "gecko") {
    const minRaw = proxy["obfs-min-packet-size"];
    const maxRaw = proxy["obfs-max-packet-size"];
    const hasMin = minRaw !== void 0 && minRaw !== null && `${minRaw}` !== "";
    const hasMax = maxRaw !== void 0 && maxRaw !== null && `${maxRaw}` !== "";
    if (hasMin || hasMax) {
      const minPacketSize = hasMin ? parseSafeIntegerValue(`${minRaw}`.trim()) : void 0;
      const rawMaxPacketSize = hasMax ? parseSafeIntegerValue(`${maxRaw}`.trim()) : void 0;
      const maxPacketSize = rawMaxPacketSize != null ? Math.min(rawMaxPacketSize, 2048) : rawMaxPacketSize;
      const effectiveMinPacketSize = minPacketSize ?? 512;
      const effectiveMaxPacketSize = maxPacketSize ?? 1200;
      if (hasMax && rawMaxPacketSize != null && rawMaxPacketSize > 2048) {
        app_default.warn(
          `Gecko obfs max packet size for proxy ${proxy.name} exceeds 2048, clamped to 2048: ${maxRaw}`
        );
      }
      if (hasMin && (minPacketSize == null || minPacketSize <= 0) || hasMax && (rawMaxPacketSize == null || rawMaxPacketSize <= 0) || effectiveMaxPacketSize < effectiveMinPacketSize) {
        app_default.error(
          `Invalid obfs packet size for proxy ${proxy.name}: min=${minRaw} max=${maxRaw}`
        );
      } else {
        if (hasMin) parsedProxy.obfs.min_packet_size = minPacketSize;
        if (hasMax) parsedProxy.obfs.max_packet_size = maxPacketSize;
      }
    }
  }
  if (proxy["obfs-password"])
    parsedProxy.obfs.password = proxy["obfs-password"];
  if (!parsedProxy.obfs.type) delete parsedProxy.obfs;
  if (proxy["bbr-profile"]) parsedProxy.bbr_profile = proxy["bbr-profile"];
  if (proxy["disable-chrome-parrot"])
    parsedProxy.disable_chrome_parrot = !!proxy["disable-chrome-parrot"];
  networkParser(proxy, parsedProxy);
  tlsParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var tuic5Parser = (proxy = {}) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "tuic",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    uuid: proxy.uuid,
    password: proxy.password,
    tls: { enabled: true, server_name: proxy.server, insecure: false }
  };
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  if (proxy["congestion-controller"] && proxy["congestion-controller"] !== "cubic")
    parsedProxy.congestion_control = proxy["congestion-controller"];
  if (proxy["udp-relay-mode"] && proxy["udp-relay-mode"] !== "native")
    parsedProxy.udp_relay_mode = proxy["udp-relay-mode"];
  if (proxy["reduce-rtt"]) parsedProxy.zero_rtt_handshake = true;
  if (proxy["udp-over-stream"]) parsedProxy.udp_over_stream = true;
  if (proxy["heartbeat-interval"])
    parsedProxy.heartbeat = `${proxy["heartbeat-interval"]}ms`;
  networkParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  tlsParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var anytlsParser = (proxy = {}, includeUnsupportedProxy = false) => {
  const parsedProxy = {
    tag: proxy.name,
    type: "anytls",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    password: proxy.password,
    tls: { enabled: true, server_name: proxy.server, insecure: false }
  };
  if (proxy["client-metadata"])
    parsedProxy.client_metadata = `${proxy["client-metadata"]}`;
  if (/^\d+$/.test(proxy["idle-session-check-interval"]))
    parsedProxy.idle_session_check_interval = `${proxy["idle-session-check-interval"]}s`;
  if (/^\d+$/.test(proxy["idle-session-timeout"]))
    parsedProxy.idle_session_timeout = `${proxy["idle-session-timeout"]}s`;
  if (/^\d+$/.test(proxy["min-idle-session"]))
    parsedProxy.min_idle_session = parseInt(
      `${proxy["min-idle-session"]}`,
      10
    );
  if (proxy["disable-reuse"] != null) {
    parsedProxy.disable_reuse = !!proxy["disable-reuse"];
  }
  detourParser(proxy, parsedProxy);
  tlsParser(proxy, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var tailscaleParser = (proxy = {}) => {
  const useControlHTTPClient = hasControlHTTPClient(proxy);
  const listenPort = parseSafeIntegerValue(proxy._listen_port);
  const parsedProxy = {
    tag: proxy.name,
    type: "tailscale",
    listen_port: listenPort != null && listenPort <= 65535 ? listenPort : void 0,
    taildrop_directory: typeof proxy._taildrop_directory === "string" ? proxy._taildrop_directory : void 0,
    on_demand: typeof proxy._on_demand === "boolean" ? proxy._on_demand : void 0,
    control_http_client: proxy["control-http-client"],
    udp_timeout: proxy["udp-timeout"],
    state_directory: proxy["state-dir"] || proxy["state-directory"],
    auth_key: proxy["auth-key"],
    control_url: proxy["control-url"],
    ephemeral: proxy.ephemeral,
    hostname: proxy.hostname,
    accept_routes: proxy["accept-routes"],
    exit_node: proxy["exit-node"],
    exit_node_allow_lan_access: proxy["exit-node-allow-lan-access"],
    advertise_routes: Array.isArray(proxy["advertise-routes"]) ? proxy["advertise-routes"] : void 0,
    advertise_exit_node: proxy["advertise-exit-node"],
    advertise_tags: Array.isArray(proxy["advertise-tags"]) ? proxy["advertise-tags"] : void 0,
    relay_server_static_endpoints: Array.isArray(
      proxy["relay-server-static-endpoints"]
    ) ? proxy["relay-server-static-endpoints"] : void 0,
    system_interface: proxy["system-interface"],
    system_interface_name: proxy["system-interface-name"]
  };
  if (/^\d+$/.test(proxy["system-interface-mtu"]))
    parsedProxy.system_interface_mtu = parseInt(
      `${proxy["system-interface-mtu"]}`,
      10
    );
  if (/^\d+$/.test(proxy["relay-server-port"]))
    parsedProxy.relay_server_port = parseInt(
      `${proxy["relay-server-port"]}`,
      10
    );
  if (!useControlHTTPClient) {
    detourParser(proxy, parsedProxy);
    ipVersionParser(proxy, parsedProxy);
    domainResolverParser(proxy, parsedProxy);
  }
  if (isPlainObject(proxy["ssh-server"])) {
    parsedProxy.ssh_server = {
      enabled: proxy["ssh-server"].enabled !== false,
      disable_pty: proxy["ssh-server"]["disable-pty"],
      disable_sftp: proxy["ssh-server"]["disable-sftp"],
      disable_forwarding: proxy["ssh-server"]["disable-forwarding"]
    };
  } else if (proxy["ssh-server"]) {
    parsedProxy.ssh_server = !!proxy["ssh-server"];
  }
  return parsedProxy;
};
var masqueParser = (proxy) => {
  const network = `${proxy.network ?? ""}`.trim().toLowerCase();
  if (!["", "h2", "h3", "quic"].includes(network)) {
    throw new Error(
      `Platform sing-box does not support MASQUE network: ${proxy.network}`
    );
  }
  const version = { h2: 2, h3: 3, quic: 3 }[network];
  const serverPort = parseSafeIntegerValue(`${proxy.port}`.trim());
  const mtu = parseSafeIntegerValue(`${proxy.mtu ?? 0}`.trim());
  if (!proxy.server || !serverPort || serverPort > 65535 || mtu == null || mtu > 4294967295) {
    throw new Error(
      `Invalid MASQUE server, port or MTU for proxy ${proxy.name}`
    );
  }
  const address = ["ipv4", "ipv6"].map((family) => getWireGuardAddressWithCIDR(proxy, family)).filter(Boolean);
  const privateKey = proxy["private-key"]?.trim();
  const publicKey = proxy["public-key"]?.trim();
  const skipCertVerify = proxy["skip-cert-verify"];
  const insecure = Number.isInteger(skipCertVerify) ? skipCertVerify !== 0 : /^(?:true|t|1)$/i.test(`${skipCertVerify ?? ""}`.trim());
  if (!address.length || !privateKey || !insecure && !publicKey) {
    throw new Error(
      `Missing MASQUE address or key for proxy ${proxy.name}`
    );
  }
  const parsedProxy = {
    type: "masque-client",
    tag: proxy.name,
    server: proxy.server,
    server_port: serverPort,
    version,
    address,
    mtu: mtu || void 0,
    warp: {
      enabled: true,
      private_key: privateKey,
      peer_public_key: insecure ? void 0 : publicKey
    },
    tls: {
      enabled: true,
      server_name: proxy.sni?.trim() || void 0,
      insecure
    },
    bind_interface: proxy["interface-name"],
    routing_mark: proxy["routing-mark"],
    tcp_multi_path: proxy.mptcp ? true : void 0
  };
  const uri = proxy.uri?.trim();
  if (uri) {
    const [, host, port, path = ""] = /^https:\/\/(\[[\da-f:.]+\]|[\w.-]+)(?::(\d+))?([/?][^#{}\s\\]*)?$/i.exec(
      uri
    ) ?? [];
    if (!host || port && (+port === 0 || +port > 65535) || /%(?![\da-f]{2})/i.test(path)) {
      throw new Error(`Invalid MASQUE URI for proxy ${proxy.name}`);
    }
    const authority = port ? `${host}:${port}` : host;
    if (authority.toLowerCase() !== "cloudflareaccess.com") {
      parsedProxy.headers = { Host: authority };
    }
    if (version !== 2 && path && path !== "/") {
      parsedProxy.path = path.startsWith("?") ? `/${path}` : path;
    }
  }
  const quicCongestion = `${proxy["congestion-controller"] ?? ""}`.trim().toLowerCase();
  if (version !== 2) {
    if (["cubic", "new_reno"].includes(quicCongestion)) {
      parsedProxy.h3_congestion_control = quicCongestion;
    } else if (["bbr", "bbr_meta_v1", "bbr_meta_v2"].includes(quicCongestion)) {
      parsedProxy.h3_congestion_control = "bbr";
    }
  }
  const ipStack = proxy["ip-stack"];
  const stackMode = `${ipStack?.mode ?? ""}`.trim().toLowerCase();
  const tcpCongestion = `${ipStack?.["congestion-controller"] ?? ""}`.trim().toLowerCase();
  if (["", "auto", "mips"].includes(stackMode) && ["reno", "cubic", "bbr"].includes(tcpCongestion)) {
    parsedProxy.tcp_congestion_control = tcpCongestion;
  }
  detourParser(proxy, parsedProxy);
  tfoParser(proxy, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  return parsedProxy;
};
var wireguardParser = (proxy = {}) => {
  const address = ["ipv4", "ipv6"].map((family) => getWireGuardAddressWithCIDR(proxy, family)).filter((i) => i);
  const listenPort = parseSafeIntegerValue(proxy._listen_port);
  const udpNatMax = parseSafeIntegerValue(proxy._udp_nat_max);
  const parsedProxy = {
    system: !!proxy.system,
    name: typeof proxy._name === "string" ? proxy._name : void 0,
    listen_port: listenPort != null && listenPort <= 65535 ? listenPort : void 0,
    on_demand: typeof proxy._on_demand === "boolean" ? proxy._on_demand : void 0,
    mtu: proxy.mtu ? parseInt(`${proxy.mtu}`, 10) : void 0,
    udp_timeout: proxy["udp-timeout"],
    udp_nat_max: udpNatMax != null && udpNatMax <= 4294967295 ? udpNatMax : void 0,
    workers: proxy["workers"] ? parseInt(`${proxy["workers"]}`, 10) : void 0,
    tag: proxy.name,
    type: "wireguard",
    server: proxy.server,
    server_port: parseInt(`${proxy.port}`, 10),
    address,
    private_key: proxy["private-key"],
    peer_public_key: proxy["public-key"],
    pre_shared_key: proxy["pre-shared-key"],
    reserved: []
  };
  for (const field of ["udp_mapping", "udp_filtering"]) {
    if ([
      "endpoint_independent",
      "address_dependent",
      "address_and_port_dependent"
    ].includes(proxy[`_${field}`])) {
      parsedProxy[field] = proxy[`_${field}`];
    }
  }
  if (parsedProxy.server_port < 0 || parsedProxy.server_port > 65535)
    throw "invalid port";
  if (proxy["fast-open"]) parsedProxy.udp_fragment = true;
  if (typeof proxy.reserved === "string") {
    parsedProxy.reserved = proxy.reserved;
  } else if (Array.isArray(proxy.reserved)) {
    for (const r of proxy.reserved) parsedProxy.reserved.push(r);
  } else {
    delete parsedProxy.reserved;
  }
  if (!Array.isArray(proxy.peers) || proxy.peers.length === 0) {
    proxy.peers = [{}];
  }
  if (proxy.peers && proxy.peers.length > 0) {
    parsedProxy.peers = [];
    for (const p of proxy.peers) {
      let address2;
      let port;
      if (p.server && p.port) {
        address2 = p.server;
        port = parseInt(`${p.port}`, 10);
      } else {
        address2 = parsedProxy.server;
        port = parseInt(`${parsedProxy.server_port}`, 10);
      }
      let allowedIps = p["allowed-ips"] || p.allowed_ips || proxy["allowed-ips"] || proxy.allowed_ips;
      if (typeof allowedIps === "string") {
        allowedIps = allowedIps.split(",").map((i) => i.trim()).filter(Boolean);
      }
      if (!Array.isArray(allowedIps) || allowedIps.length === 0) {
        allowedIps = ["0.0.0.0/0", ...proxy.ipv6 ? ["::/0"] : []];
      }
      const peer = {
        address: address2,
        port,
        persistent_keepalive_interval: p["persistent-keepalive-interval"] ? parseInt(`${p["persistent-keepalive-interval"]}`, 10) : void 0,
        public_key: p["public-key"] || p["public_key"] || parsedProxy.peer_public_key,
        pre_shared_key: p["pre-shared-key"] || p["pre_shared_key"] || parsedProxy.pre_shared_key,
        allowed_ips: allowedIps,
        reserved: []
      };
      if (typeof p.reserved === "string") {
        peer.reserved.push(p.reserved);
      } else if (Array.isArray(p.reserved)) {
        for (const r of p.reserved) peer.reserved.push(r);
      } else {
        delete peer.reserved;
      }
      if (!Array.isArray(peer.reserved) || peer.reserved.length === 0) {
        peer.reserved = parsedProxy.reserved;
      }
      parsedProxy.peers.push(peer);
    }
  }
  tfoParser(proxy, parsedProxy);
  detourParser(proxy, parsedProxy);
  smuxParser(proxy.smux, parsedProxy);
  ipVersionParser(proxy, parsedProxy);
  domainResolverParser(proxy, parsedProxy);
  delete parsedProxy.server;
  delete parsedProxy.server_port;
  delete parsedProxy.pre_shared_key;
  delete parsedProxy.peer_public_key;
  delete parsedProxy.reserved;
  return parsedProxy;
};
function singbox_Producer() {
  const type = "ALL";
  const produce2 = (proxies, type2, opts = {}) => {
    const list = [];
    const originalShadowTLS = new Map(
      proxies.filter(
        (proxy) => proxy?.plugin === "shadow-tls" && proxy?.["plugin-opts"]
      ).map((proxy) => [
        proxy,
        {
          plugin: proxy.plugin,
          "plugin-opts": proxy["plugin-opts"] ? JSON.parse(JSON.stringify(proxy["plugin-opts"])) : void 0,
          "obfs-opts": proxy["obfs-opts"] ? JSON.parse(JSON.stringify(proxy["obfs-opts"])) : void 0
        }
      ])
    );
    ClashMeta_Producer({ forSingBox: true }).produce(proxies, "internal", { "include-unsupported-proxy": true }).map((proxy) => {
      const listStart = list.length;
      try {
        const shadowTLS = originalShadowTLS.get(proxy);
        if (shadowTLS) {
          proxy.plugin = shadowTLS.plugin;
          proxy["plugin-opts"] = shadowTLS["plugin-opts"];
          if (shadowTLS["obfs-opts"]) {
            proxy["obfs-opts"] = shadowTLS["obfs-opts"];
          } else {
            delete proxy["obfs-opts"];
          }
        }
        const shadowTLSPluginOpts = getShadowTLSPluginOpts(proxy);
        const shadowTLSEnabled = Boolean(
          shadowTLSPluginOpts && (shadowTLSPluginOpts.password || shadowTLSPluginOpts.version != null && Number(shadowTLSPluginOpts.version) !== 0)
        );
        let streamShadowTLSOutbound;
        if (shadowTLSEnabled && ["vmess", "vless", "trojan"].includes(proxy.type)) {
          if (proxy["reality-opts"]) {
            throw new Error(
              `Platform sing-box cannot chain ShadowTLS with Reality for proxy ${proxy.name}`
            );
          }
          if (["vmess", "vless"].includes(proxy.type) && proxy.network === "h2") {
            throw new Error(
              `Platform sing-box cannot chain ShadowTLS with network h2 for proxy ${proxy.name}`
            );
          }
          if (proxy.type === "vless" && proxy.flow === "xtls-rprx-vision") {
            throw new Error(
              `Platform sing-box cannot chain ShadowTLS with flow xtls-rprx-vision for proxy ${proxy.name}`
            );
          }
          const rawVersion = shadowTLSPluginOpts.version;
          const parsedVersion = typeof rawVersion === "string" && rawVersion.trim() === "" ? NaN : Number(rawVersion ?? 0);
          const version = parsedVersion === 0 ? 2 : parsedVersion;
          if (!Number.isInteger(version) || ![1, 2, 3].includes(version)) {
            throw new Error(
              `Platform sing-box does not support shadow-tls version ${rawVersion} for proxy ${proxy.name}`
            );
          }
          streamShadowTLSOutbound = shadowTLSOutboundParser(
            proxy,
            { ...shadowTLSPluginOpts, version }
          );
        }
        if (proxy.type === "anytls" && shadowTLSEnabled) {
          throw new Error(
            "Platform sing-box cannot replace AnyTLS TLS with ShadowTLS"
          );
        }
        if (["xhttp"].includes(proxy.network))
          throw new Error(
            `Platform sing-box does not support network: ${proxy.network}`
          );
        switch (proxy.type) {
          case "ssh":
            list.push(sshParser(proxy));
            break;
          case "http":
            list.push(httpParser(proxy));
            break;
          case "socks5":
            if (proxy.tls) {
              throw new Error(
                `Platform sing-box does not support proxy type: ${proxy.type} with tls`
              );
            } else {
              list.push(socks5Parser(proxy));
            }
            break;
          case "ss":
            if (proxy.plugin === "shadow-tls") {
              const { ssPart, stPart } = shadowTLSParser(proxy);
              list.push(ssPart);
              list.push(stPart);
            } else {
              list.push(ssParser(proxy));
            }
            break;
          case "ssr":
            if (opts["include-unsupported-proxy"]) {
              list.push(ssrParser(proxy));
            } else {
              throw new Error(
                `Platform sing-box does not support proxy type: ${proxy.type}`
              );
            }
            break;
          case "snell": {
            list.push(
              snellParser(
                proxy,
                opts["include-unsupported-proxy"]
              )
            );
            const shadowTLSPluginOpts2 = getShadowTLSPluginOpts(proxy);
            if (shadowTLSPluginOpts2) {
              list.push(
                shadowTLSOutboundParser(
                  proxy,
                  shadowTLSPluginOpts2
                )
              );
            }
            break;
          }
          case "vmess":
            if (!proxy.network || ["tcp", "ws", "grpc", "h2", "http"].includes(
              proxy.network
            )) {
              list.push(vmessParser(proxy));
            } else {
              throw new Error(
                `Platform sing-box does not support proxy type: ${proxy.type} with network ${proxy.network}`
              );
            }
            break;
          case "vless":
            if (proxy.encryption && proxy.encryption !== "none") {
              throw new Error(
                `VLESS encryption is not supported`
              );
            }
            if (!proxy.flow || ["xtls-rprx-vision"].includes(proxy.flow)) {
              list.push(vlessParser(proxy));
            } else {
              throw new Error(
                `Platform sing-box does not support proxy type: ${proxy.type} with flow ${proxy.flow}`
              );
            }
            break;
          case "trojan":
            if (!proxy.flow) {
              list.push(trojanParser(proxy));
            } else {
              throw new Error(
                `Platform sing-box does not support proxy type: ${proxy.type} with flow ${proxy.flow}`
              );
            }
            break;
          case "naive":
            list.push(naiveParser(proxy));
            break;
          case "hysteria":
            list.push(hysteriaParser(proxy));
            break;
          case "hysteria2":
            list.push(
              hysteria2Parser(
                proxy,
                opts["include-unsupported-proxy"]
              )
            );
            break;
          case "tuic":
            if (!proxy.token || proxy.token.length === 0) {
              list.push(tuic5Parser(proxy));
            } else {
              throw new Error(
                `Platform sing-box does not support proxy type: TUIC v4`
              );
            }
            break;
          case "wireguard":
            list.push(wireguardParser(proxy));
            break;
          case "masque":
            if (!opts["include-unsupported-proxy"]) {
              throw new Error(
                `Platform sing-box does not support proxy type: ${proxy.type}`
              );
            }
            list.push(masqueParser(proxy));
            break;
          case "anytls":
            list.push(
              anytlsParser(
                proxy,
                opts["include-unsupported-proxy"]
              )
            );
            break;
          case "tailscale":
            list.push(tailscaleParser(proxy));
            break;
          default:
            throw new Error(
              `Platform sing-box does not support proxy type: ${proxy.type}`
            );
        }
        if (streamShadowTLSOutbound) {
          const outbound = list[listStart];
          outbound.detour = getShadowTLSTag(proxy);
          delete outbound.tls;
          list.push(streamShadowTLSOutbound);
        }
        if (opts["include-unsupported-proxy"] && proxy["name-cert-verify"]) {
          for (let i = listStart; i < list.length; i++) {
            const outbound = list[i];
            if (outbound.tls && outbound.type !== "masque-client")
              outbound.tls.certificate_server_name = proxy["name-cert-verify"];
          }
        }
      } catch (e) {
        list.length = listStart;
        app_default.error(e.message ?? e);
      }
    });
    if (type2 === "internal") return list;
    const categorized = list.reduce(
      (result, item) => {
        if (["wireguard", "tailscale", "masque-client"].includes(
          item.type
        )) {
          result.endpoints.push(item);
        } else {
          result.outbounds.push(item);
        }
        return result;
      },
      { outbounds: [], endpoints: [] }
    );
    return JSON.stringify(categorized, null, 2);
  };
  return { type, produce: produce2 };
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/egern.js
var ipVersions5 = {
  dual: "dual_stack",
  ipv4: "v4_only",
  ipv6: "v6_only",
  "v4-only": "v4_only",
  "v6-only": "v6_only",
  "ipv4-prefer": "v4_prefer",
  "ipv6-prefer": "v6_prefer",
  "prefer-v4": "v4_prefer",
  "prefer-v6": "v6_prefer"
};
var EGERN_V2RAY_NETWORKS = [
  "h2",
  "http",
  "ws",
  "tcp",
  "grpc",
  "xhttp",
  "httpupgrade"
];
var EGERN_TROJAN_NETWORKS = ["http", "ws", "tcp", "httpupgrade"];
var EGERN_VLESS_FLOWS = [
  "xtls-rprx-vision",
  // Xray 客户端的写法，Egern 按 xtls-rprx-vision 处理
  "xtls-rprx-vision-udp443",
  ""
];
function Egern_Producer() {
  const type = "ALL";
  const produce2 = (proxies, type2, opts = {}) => {
    const list = proxies.filter((proxy) => {
      if (![
        "http",
        "https",
        "socks5",
        "ss",
        "ssr",
        "trojan",
        "hysteria2",
        "vless",
        "vmess",
        "tuic",
        "wireguard",
        "anytls",
        "ssh",
        "snell"
      ].includes(proxy.type) || proxy.type === "ss" && (proxy.plugin === "obfs" && !["http", "tls"].includes(
        proxy["plugin-opts"]?.mode
      ) || ![
        "chacha20-ietf-poly1305",
        "chacha20-poly1305",
        "aes-256-gcm",
        "aes-128-gcm",
        "none",
        "tbale",
        "rc4",
        "rc4-md5",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "bf-cfb",
        "camellia-128-cfb",
        "camellia-192-cfb",
        "camellia-256-cfb",
        "cast5-cfb",
        "des-cfb",
        "idea-cfb",
        "rc2-cfb",
        "seed-cfb",
        "salsa20",
        "chacha20",
        "chacha20-ietf",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm"
      ].includes(proxy.cipher)) || ["vmess", "vless"].includes(proxy.type) && (proxy.network && !EGERN_V2RAY_NETWORKS.includes(proxy.network) || !isEgernGrpcGun(proxy)) || proxy.type === "trojan" && proxy.network && !EGERN_TROJAN_NETWORKS.includes(proxy.network) || proxy.type === "vless" && typeof proxy.flow !== "undefined" && !EGERN_VLESS_FLOWS.includes(proxy.flow) || proxy.type === "tuic" && proxy.token && proxy.token.length !== 0) {
        return false;
      } else if (proxy.type === "snell" && normalizeSnellVersion(proxy.version) === null) {
        return false;
      } else if (proxy.type === "ssr" && !isEgernSsr(proxy)) {
        return false;
      } else if (["anytls"].includes(proxy.type) && proxy.network && !["tcp"].includes(proxy.network)) {
        return false;
      } else if (isEgernHttpUpgrade(proxy) && !["vmess", "vless", "trojan"].includes(proxy.type)) {
        return false;
      }
      return true;
    }).map((proxy) => {
      try {
        const original = { ...proxy };
        let flow;
        if (proxy.tls && !proxy.sni) {
          proxy.sni = proxy.server;
        }
        const prev_hop = proxy.prev_hop || proxy["underlying-proxy"] || proxy["dialer-proxy"] || proxy.detour;
        if (proxy.type === "http") {
          proxy = {
            type: proxy.tls ? "https" : "http",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            username: proxy.username,
            password: proxy.password,
            ...hasHeaders(proxy) ? {
              headers: proxy.headers
            } : {},
            tfo: getTfo(proxy),
            ...proxy.tls ? {
              sni: proxy.sni,
              skip_tls_verify: proxy["skip-cert-verify"],
              reality: getReality(proxy)
            } : {}
          };
        } else if (proxy.type === "https") {
          proxy = {
            type: "https",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            username: proxy.username,
            password: proxy.password,
            ...hasHeaders(proxy) ? {
              headers: proxy.headers
            } : {},
            tfo: getTfo(proxy),
            sni: proxy.sni,
            skip_tls_verify: proxy["skip-cert-verify"],
            reality: getReality(proxy)
          };
        } else if (proxy.type === "socks5") {
          proxy = {
            type: proxy.tls ? "socks5_tls" : "socks5",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            username: proxy.username,
            password: proxy.password,
            tfo: getTfo(proxy),
            udp_relay: getUdpRelay(proxy),
            ...proxy.tls ? {
              sni: proxy.sni,
              skip_tls_verify: proxy["skip-cert-verify"],
              reality: getReality(proxy)
            } : {}
          };
        } else if (proxy.type === "ss") {
          proxy = {
            type: "shadowsocks",
            name: proxy.name,
            method: proxy.cipher === "chacha20-ietf-poly1305" ? "chacha20-poly1305" : proxy.cipher,
            server: proxy.server,
            port: proxy.port,
            password: proxy.password,
            tfo: getTfo(proxy),
            udp_relay: getUdpRelay(proxy)
          };
          if (isPresent2(original, "plugin")) {
            if (original.plugin === "obfs") {
              proxy.obfs = original["plugin-opts"].mode;
              proxy.obfs_host = original["plugin-opts"].host;
              proxy.obfs_uri = original["plugin-opts"].path;
            } else if (!["shadow-tls"].includes(original.plugin)) {
              throw new Error(
                `plugin ${original.plugin} is not supported`
              );
            }
          }
        } else if (proxy.type === "ssr") {
          proxy = {
            type: "shadowsocksr",
            name: proxy.name,
            method: normalizeSsrMethod(proxy.cipher),
            server: proxy.server,
            port: proxy.port,
            password: proxy.password,
            protocol: normalizeSsrPlugin(proxy.protocol),
            protocol_param: proxy["protocol-param"],
            obfs: normalizeSsrPlugin(proxy.obfs),
            obfs_param: proxy["obfs-param"],
            tfo: getTfo(proxy),
            udp_relay: getUdpRelay(proxy)
          };
        } else if (proxy.type === "hysteria2") {
          proxy = {
            type: "hysteria2",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            auth: proxy.password,
            ...getEgernBandwidths(proxy),
            tfo: getTfo(proxy),
            udp_relay: getUdpRelay(proxy),
            sni: proxy.sni,
            skip_tls_verify: proxy["skip-cert-verify"],
            port_hopping: proxy.ports,
            port_hopping_interval: proxy["hop-interval"]
          };
          if (original["obfs-password"] && original.obfs == "salamander") {
            proxy.obfs = "salamander";
            proxy.obfs_password = original["obfs-password"];
          }
        } else if (proxy.type === "tuic") {
          proxy = {
            type: "tuic",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            uuid: proxy.uuid,
            password: proxy.password,
            sni: proxy.sni,
            alpn: Array.isArray(proxy.alpn) ? proxy.alpn : [proxy.alpn || "h3"],
            skip_tls_verify: proxy["skip-cert-verify"],
            port_hopping: proxy.ports,
            port_hopping_interval: proxy["hop-interval"]
          };
        } else if (proxy.type === "trojan") {
          if (isEgernHttpUpgrade(proxy)) {
            proxy.http_upgrade = getEgernHttpUpgrade(proxy);
          } else if (proxy.network === "ws") {
            proxy.websocket = {
              path: proxy["ws-opts"]?.path,
              host: proxy["ws-opts"]?.headers?.Host
            };
          }
          proxy = {
            type: "trojan",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            password: proxy.password,
            tfo: getTfo(proxy),
            udp_relay: getUdpRelay(proxy),
            sni: proxy.sni,
            skip_tls_verify: proxy["skip-cert-verify"],
            reality: getReality(proxy),
            websocket: proxy.websocket,
            http_upgrade: proxy.http_upgrade
          };
        } else if (proxy.type === "anytls") {
          proxy = {
            type: "anytls",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            password: proxy.password,
            tfo: getTfo(proxy),
            udp_relay: getUdpRelay(proxy),
            sni: proxy.sni,
            skip_tls_verify: proxy["skip-cert-verify"],
            reality: getReality(proxy)
          };
        } else if (proxy.type === "vmess") {
          const security = normalizeVmessSecurity(proxy.cipher);
          if (isEgernHttpUpgrade(proxy)) {
            proxy.transport = getEgernHttpUpgradeTransport(proxy);
          } else if (proxy.network === "ws") {
            proxy.transport = {
              [proxy.tls ? "wss" : "ws"]: {
                path: proxy["ws-opts"]?.path,
                headers: {
                  Host: proxy["ws-opts"]?.headers?.Host
                },
                sni: proxy.tls ? proxy.sni : void 0,
                skip_tls_verify: proxy.tls ? proxy["skip-cert-verify"] : void 0
              }
            };
          } else if (proxy.network === "http") {
            proxy.transport = {
              http1: {
                method: proxy["http-opts"]?.method,
                path: Array.isArray(
                  proxy["http-opts"]?.path
                ) ? proxy["http-opts"]?.path[0] : proxy["http-opts"]?.path,
                headers: {
                  Host: Array.isArray(
                    proxy["http-opts"]?.headers?.Host
                  ) ? proxy["http-opts"]?.headers?.Host[0] : proxy["http-opts"]?.headers?.Host
                },
                skip_tls_verify: proxy["skip-cert-verify"]
              }
            };
          } else if (proxy.network === "h2") {
            proxy.transport = {
              http2: {
                method: proxy["h2-opts"]?.method,
                path: Array.isArray(proxy["h2-opts"]?.path) ? proxy["h2-opts"]?.path[0] : proxy["h2-opts"]?.path,
                headers: getH2Headers(proxy["h2-opts"]),
                sni: proxy.sni,
                skip_tls_verify: proxy["skip-cert-verify"]
              }
            };
          } else if (proxy.network === "grpc") {
            proxy.transport = getGrpcTransport(proxy);
          } else if (proxy.network === "xhttp") {
            proxy.transport = getEgernXhttpTransport(
              proxy,
              original
            );
          } else if ((proxy.network === "tcp" || !proxy.network) && proxy.tls) {
            proxy.transport = {
              tls: {
                sni: proxy.tls ? proxy.sni : void 0,
                skip_tls_verify: proxy.tls ? proxy["skip-cert-verify"] : void 0
              }
            };
          }
          let legacy = false;
          if (isPresent2(proxy, "aead") && !proxy.aead) {
            legacy = true;
          } else if (isPresent2(proxy, "alterId") && proxy.alterId !== 0) {
            legacy = true;
          }
          proxy = {
            type: "vmess",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            user_id: proxy.uuid,
            security,
            tfo: getTfo(proxy),
            legacy,
            udp_relay: getUdpRelay(proxy),
            transport: proxy.transport
          };
        } else if (proxy.type === "vless") {
          const encryption = getEgernVlessEncryption(
            proxy.encryption
          );
          if (isEgernHttpUpgrade(proxy)) {
            proxy.transport = getEgernHttpUpgradeTransport(proxy);
          } else if (proxy.network === "ws") {
            proxy.transport = {
              [proxy.tls ? "wss" : "ws"]: {
                path: proxy["ws-opts"]?.path,
                headers: {
                  Host: proxy["ws-opts"]?.headers?.Host
                },
                sni: proxy.tls ? proxy.sni : void 0,
                skip_tls_verify: proxy.tls ? proxy["skip-cert-verify"] : void 0
              }
            };
          } else if (proxy.network === "http") {
            proxy.transport = {
              http1: {
                method: proxy["http-opts"]?.method,
                path: Array.isArray(
                  proxy["http-opts"]?.path
                ) ? proxy["http-opts"]?.path[0] : proxy["http-opts"]?.path,
                headers: {
                  Host: Array.isArray(
                    proxy["http-opts"]?.headers?.Host
                  ) ? proxy["http-opts"]?.headers?.Host[0] : proxy["http-opts"]?.headers?.Host
                },
                skip_tls_verify: proxy["skip-cert-verify"]
              }
            };
          } else if (proxy.network === "h2") {
            proxy.transport = {
              http2: {
                method: proxy["h2-opts"]?.method,
                path: Array.isArray(proxy["h2-opts"]?.path) ? proxy["h2-opts"]?.path[0] : proxy["h2-opts"]?.path,
                headers: getH2Headers(proxy["h2-opts"]),
                sni: proxy.sni,
                skip_tls_verify: proxy["skip-cert-verify"]
              }
            };
          } else if (proxy.network === "grpc") {
            proxy.transport = getGrpcTransport(proxy);
          } else if (proxy.network === "xhttp") {
            proxy.transport = getEgernXhttpTransport(
              proxy,
              original
            );
          } else if (proxy.network === "tcp" || !proxy.network) {
            proxy.transport = {
              [proxy.tls ? "tls" : "tcp"]: {
                sni: proxy.tls ? proxy.sni : void 0,
                skip_tls_verify: proxy.tls ? proxy["skip-cert-verify"] : void 0,
                reality: getReality(proxy)
              }
            };
            flow = proxy.flow;
          }
          if (encryption) flow = proxy.flow;
          if (flow === "") flow = void 0;
          proxy = {
            type: "vless",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            user_id: proxy.uuid,
            security: proxy.cipher,
            tfo: getTfo(proxy),
            udp_relay: getUdpRelay(proxy),
            transport: proxy.transport,
            flow,
            ...encryption ? { encryption } : {}
          };
        } else if (proxy.type === "wireguard") {
          if (Array.isArray(proxy.peers) && proxy.peers.length > 0) {
            proxy.server = proxy.peers[0].server;
            proxy.port = proxy.peers[0].port;
            proxy.ip = proxy.peers[0].ip;
            proxy.ipv6 = proxy.peers[0].ipv6;
            proxy["public-key"] = proxy.peers[0]["public-key"];
            proxy["preshared-key"] = proxy.peers[0]["pre-shared-key"];
            proxy["allowed-ips"] = proxy.peers[0]["allowed-ips"];
            proxy.reserved = proxy.peers[0].reserved;
          }
          proxy = {
            type: "wireguard",
            name: proxy.name,
            local_ipv4: getWireGuardAddressWithCIDR(
              proxy,
              "ipv4"
            ),
            local_ipv6: getWireGuardAddressWithCIDR(
              proxy,
              "ipv6"
            ),
            server: proxy.server,
            port: proxy.port,
            private_key: proxy["private-key"],
            peer_public_key: proxy["public-key"],
            preshared_key: proxy["preshared-key"] ?? proxy["pre-shared-key"],
            reserved: proxy.reserved ? Array.isArray(proxy.reserved) ? proxy.reserved : proxy.reserved.split(/\s*\/\s*/).map((item) => item.trim()).filter((item) => item.length > 0) : void 0,
            dns_servers: proxy.dns ? Array.isArray(proxy.dns) ? proxy.dns : proxy.dns.split(/\s*,\s*/).map((item) => item.trim()).filter((item) => item.length > 0) : void 0,
            mtu: proxy.mtu,
            keepalive: proxy.keepalive
          };
        } else if (proxy.type === "ssh") {
          proxy = {
            type: "ssh",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            username: proxy.username,
            password: proxy.password,
            private_key: proxy["private-key"],
            // private_key_passphrase: proxy['private-key-passphrase'],
            host_keys: proxy["host-key"],
            tfo: getTfo(proxy)
          };
        } else if (proxy.type === "snell") {
          const snellVersion = normalizeSnellVersion(
            proxy.version
          );
          const obfs = proxy["obfs-opts"]?.mode || proxy.obfs;
          if (snellVersion === 6 && obfs) {
            throw new Error(
              `Snell version 6 does not support obfs`
            );
          }
          if ([4, 5].includes(snellVersion) && obfs === "tls") {
            throw new Error(
              `Snell version ${snellVersion} does not support TLS obfs`
            );
          }
          const supportsUdp = snellVersion == null || snellVersion >= 3;
          proxy = {
            type: "snell",
            name: proxy.name,
            server: proxy.server,
            port: proxy.port,
            psk: proxy.psk,
            version: snellVersion,
            ...supportsUdp ? {
              udp_relay: getUdpRelay(proxy)
            } : {},
            reuse: proxy.reuse,
            obfs,
            obfs_host: proxy["obfs-opts"]?.host || proxy["obfs-host"] || proxy.obfs_host,
            tfo: getTfo(proxy),
            ...getEgernSnellOptions(
              original,
              snellVersion,
              supportsUdp
            )
          };
        }
        if ([
          "http",
          "https",
          "socks5",
          "ss",
          "ssr",
          "trojan",
          "vless",
          "vmess",
          "anytls",
          "ssh",
          "snell"
        ].includes(original.type)) {
          if (["shadow-tls"].includes(original.plugin) && original["plugin-opts"]) {
            if (original["plugin-opts"].version != 3)
              throw new Error(
                `shadow-tls version ${original["plugin-opts"].version} is not supported`
              );
            proxy.shadow_tls = {
              password: original["plugin-opts"].password,
              sni: original["plugin-opts"].host
            };
          }
        }
        const fingerprintSha256 = getFingerprintSha256(original);
        if (fingerprintSha256) {
          if (supportsRootFingerprintSha256(original, proxy)) {
            proxy.fingerprint_sha256 = fingerprintSha256;
          }
          addTransportFingerprintSha256(
            proxy.transport,
            fingerprintSha256
          );
        }
        if ([
          "socks5",
          "ss",
          "ssr",
          "trojan",
          "vless",
          "vmess",
          "wireguard",
          "tuic",
          "hysteria2",
          "anytls",
          "ssh",
          "snell"
        ].includes(original.type)) {
          if (["on", "true", true, "1", 1].includes(
            original["block-quic"]
          )) {
            proxy.block_quic = true;
          } else if (["off", "false", false, "0", 0].includes(
            original["block-quic"]
          )) {
            proxy.block_quic = false;
          }
        }
        if (["ss", "ssr"].includes(original.type) && proxy.shadow_tls && original["udp-port"] > 0 && original["udp-port"] <= 65535) {
          proxy["udp_port"] = original["udp-port"];
        }
        if (original["ip-version"]) {
          proxy.ip_version = ipVersions5[original["ip-version"]] || original["ip-version"];
        }
        delete proxy.subName;
        delete proxy.collectionName;
        delete proxy.id;
        delete proxy.resolved;
        delete proxy["no-resolve"];
        if (proxy.transport) {
          for (const key in proxy.transport) {
            if (
              // 这些传输层没有参数也成立，不能删成 tcp
              ![
                "grpc",
                "xhttp",
                "http_upgrade",
                "http_upgrade_tls"
              ].includes(key) && (Object.keys(proxy.transport[key]).length === 0 || Object.values(proxy.transport[key]).every(
                (value) => value == null
              ))
            ) {
              delete proxy.transport[key];
            }
          }
          if (Object.keys(proxy.transport).length === 0) {
            delete proxy.transport;
          }
        }
        if (type2 !== "internal") {
          for (const key in proxy) {
            if (proxy[key] == null || /^_/i.test(key)) {
              delete proxy[key];
            }
          }
        }
        return {
          [proxy.type]: {
            ...proxy,
            type: void 0,
            prev_hop
          }
        };
      } catch (err) {
        app_default.error(
          `Cannot produce proxy: ${proxy.name}
Reason: ${err}`
        );
        return null;
      }
    }).filter(Boolean);
    return produceProxyListOutput(list, type2, opts);
  };
  return { type, produce: produce2 };
}
function hasHeaders(proxy) {
  return proxy?.headers && typeof proxy.headers === "object" && Object.keys(proxy.headers).length > 0;
}
function getTfo(proxy) {
  return !!(proxy.tfo ?? proxy["fast-open"]);
}
function getUdpRelay(proxy) {
  return proxy.udp ?? proxy.udp_relay;
}
function getNonEmptyValue(value) {
  if (value == null) return void 0;
  if (typeof value === "string" && value.length === 0) return void 0;
  return value;
}
function compact(object) {
  return Object.fromEntries(
    Object.entries(object).filter(([, value]) => value != null)
  );
}
function getReality(proxy) {
  const realityOpts = proxy?.["reality-opts"];
  if (!realityOpts) return void 0;
  const reality = {};
  const publicKey = getNonEmptyValue(realityOpts["public-key"]);
  const shortId = getNonEmptyValue(realityOpts["short-id"]);
  if (publicKey != null) reality.public_key = publicKey;
  if (shortId != null) reality.short_id = shortId;
  return Object.keys(reality).length > 0 ? reality : void 0;
}
function getEgernXhttpReality(proxy) {
  const realityOpts = proxy?.["reality-opts"];
  if (realityOpts && getNonEmptyValue(realityOpts["public-key"]) == null) {
    throw new Error("REALITY requires a non-blank public-key");
  }
  return getReality(proxy);
}
function getGrpcTransport(proxy) {
  return {
    grpc: {
      service_name: proxy["grpc-opts"]?.["grpc-service-name"],
      sni: proxy.sni,
      reality: getReality(proxy),
      skip_tls_verify: proxy["skip-cert-verify"]
    }
  };
}
function isEgernGrpcGun(proxy) {
  if (proxy.network !== "grpc") return true;
  const grpcType = proxy["grpc-opts"]?.["_grpc-type"];
  if (grpcType == null) return true;
  return `${grpcType}`.trim().toLowerCase() === "gun";
}
function normalizeSnellVersion(version) {
  if (version == null) return void 0;
  const normalized = `${version}`.trim();
  return /^[1-6]$/.test(normalized) ? Number(normalized) : null;
}
function getEgernSnellOptions(proxy, snellVersion, supportsUdp) {
  const mode = snellVersion === 6 ? normalizeSnellV6Mode(proxy.mode) : void 0;
  const udpPort = supportsUdp ? getPort(proxy["udp-port"]) : void 0;
  const obfsUri = proxy["obfs-opts"]?.path || proxy["obfs-uri"] || proxy.obfs_uri;
  return {
    ...mode ? { mode } : {},
    ...(snellVersion == null || snellVersion === 1) && [true, "true"].includes(proxy.aes) ? { aes: true } : {},
    ...udpPort != null ? { udp_port: udpPort } : {},
    ...obfsUri ? { obfs_uri: obfsUri } : {}
  };
}
function getPort(value) {
  const port = normalizeXhttpIntegerValue(value, { allowNegative: false });
  return port != null && port >= 1 && port <= 65535 ? port : void 0;
}
var BANDWIDTH_BIT_UNITS = {
  "": 1e6,
  b: 1,
  bps: 1,
  k: 1e3,
  kb: 1e3,
  kbps: 1e3,
  m: 1e6,
  mb: 1e6,
  mbps: 1e6,
  g: 1e9,
  gb: 1e9,
  gbps: 1e9,
  t: 1e12,
  tb: 1e12,
  tbps: 1e12
};
var BANDWIDTH_BYTE_PREFIXES = { "": 1, k: 1e3, m: 1e6, g: 1e9, t: 1e12 };
function parseBandwidthBps(value) {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? value * 1e6 : void 0;
  }
  const match = /^(\d+)\s*([a-z]*)$/i.exec(`${value}`.trim());
  if (!match) return void 0;
  const [, digits, unit] = match;
  let scale;
  if (unit.endsWith("Bps")) {
    const prefix = unit.slice(0, -3).toLowerCase();
    if (Object.hasOwn(BANDWIDTH_BYTE_PREFIXES, prefix)) {
      scale = BANDWIDTH_BYTE_PREFIXES[prefix] * 8;
    }
  } else if (Object.hasOwn(BANDWIDTH_BIT_UNITS, unit.toLowerCase())) {
    scale = BANDWIDTH_BIT_UNITS[unit.toLowerCase()];
  }
  if (scale == null) return void 0;
  const bps = parseInt(digits, 10) * scale;
  return Number.isSafeInteger(bps) ? bps : void 0;
}
function getEgernBandwidth(proxy, key) {
  const value = proxy[key];
  if (value == null || `${value}`.trim() === "") return void 0;
  const bps = parseBandwidthBps(value);
  if (bps == null) {
    app_default.warn(
      `Egern Hysteria2 proxy ${proxy.name}: ${key} ${value} is not a valid bandwidth; ignored`
    );
    return void 0;
  }
  if (bps === 0) return void 0;
  if (bps % 1e6 === 0) return bps / 1e6;
  return bps % 1e3 === 0 ? `${bps / 1e3} kbps` : `${bps} bps`;
}
function getEgernBandwidths(proxy) {
  const up = getEgernBandwidth(proxy, "up");
  const down = getEgernBandwidth(proxy, "down");
  return {
    ...up != null ? { bandwidth_up: up } : {},
    ...down != null ? { bandwidth_down: down } : up != null ? { bandwidth_down: 0 } : {}
  };
}
function getEgernHeaders(headers) {
  if (!isPlainObject(headers)) return void 0;
  const result = {};
  for (const [key, value] of Object.entries(headers)) {
    const headerValue = getFirstValue(value);
    if (!isNotBlank(key) || headerValue == null || typeof headerValue === "object") {
      continue;
    }
    result[key] = `${headerValue}`;
  }
  return Object.keys(result).length > 0 ? result : void 0;
}
function isEgernHttpUpgrade(proxy) {
  return proxy.network === "httpupgrade" || proxy.network === "ws" && Boolean(proxy["ws-opts"]?.["v2ray-http-upgrade"]);
}
function getEgernHttpUpgrade(proxy) {
  if (proxy["reality-opts"]) {
    throw new Error("REALITY over HTTPUpgrade is not supported");
  }
  const opts = (proxy.network === "httpupgrade" ? proxy["http-upgrade-opts"] : proxy["ws-opts"]) ?? {};
  return compact({
    path: getNonEmptyValue(opts.path) ?? "/",
    headers: getEgernHeaders(opts.headers)
  });
}
function getEgernHttpUpgradeTransport(proxy) {
  const upgrade = getEgernHttpUpgrade(proxy);
  if (!proxy.tls) return { http_upgrade: upgrade };
  return {
    http_upgrade_tls: compact({
      ...upgrade,
      sni: proxy.sni,
      skip_tls_verify: proxy["skip-cert-verify"]
    })
  };
}
function getEgernVlessEncryption(value) {
  if (value == null) return void 0;
  const encryption = `${value}`.trim();
  if (!encryption || encryption.toLowerCase() === "none") return void 0;
  const [method, mode, rtt, ...settings] = encryption.split(".");
  if (method !== "mlkem768x25519plus" || !["native", "xorpub", "random"].includes(mode) || !["0rtt", "1rtt"].includes(rtt) || !settings.some((part) => part && !/^-?\d+-\d+-\d+$/.test(part))) {
    throw new Error("Unsupported VLESS encryption format");
  }
  return encryption;
}
var EGERN_XHTTP_MODES = ["auto", "packet-up", "stream-up", "stream-one"];
var EGERN_XHTTP_EXTRA_FIELDS = {
  "x-padding-bytes": ["x_padding_bytes", "range"],
  "x-padding-obfs-mode": ["x_padding_obfs_mode", "boolean"],
  "x-padding-key": ["x_padding_key", "string"],
  "x-padding-header": ["x_padding_header", "string"],
  "x-padding-placement": ["x_padding_placement", "string"],
  "x-padding-method": ["x_padding_method", "string"],
  "no-grpc-header": ["no_grpc_header", "boolean"],
  "uplink-http-method": ["uplink_http_method", "string"],
  "session-placement": ["session_placement", "string"],
  "session-key": ["session_key", "string"],
  "session-table": ["session_table", "string"],
  "session-length": ["session_length", "range"],
  "seq-placement": ["seq_placement", "string"],
  "seq-key": ["seq_key", "string"],
  "uplink-data-placement": ["uplink_data_placement", "string"],
  "uplink-data-key": ["uplink_data_key", "string"],
  "uplink-chunk-size": ["uplink_chunk_size", "range"],
  "sc-max-each-post-bytes": ["sc_max_each_post_bytes", "range"],
  "sc-min-posts-interval-ms": ["sc_min_posts_interval_ms", "range"]
};
var EGERN_XHTTP_XMUX_FIELDS = {
  "max-concurrency": ["max_concurrency", "range"],
  "max-connections": ["max_connections", "range"],
  "c-max-reuse-times": ["c_max_reuse_times", "range"],
  "h-max-request-times": ["h_max_request_times", "range"],
  "h-max-reusable-secs": ["h_max_reusable_secs", "range"],
  "h-keep-alive-period": ["h_keep_alive_period", "integer"]
};
function getEgernXhttpValue(value, kind) {
  if (value == null) return void 0;
  switch (kind) {
    case "range":
      if (typeof value === "number") {
        return Number.isSafeInteger(value) ? value : void 0;
      }
      return typeof value === "string" ? value : void 0;
    case "integer":
      return normalizeXhttpIntegerValue(value);
    case "boolean":
      if (typeof value === "boolean") return value;
      return value === "true" || value === "false" ? value === "true" : void 0;
    default:
      if (typeof value === "string") return value;
      return typeof value === "number" && Number.isFinite(value) ? `${value}` : void 0;
  }
}
function getEgernXhttpFields(source, fields) {
  const result = {};
  if (!isPlainObject(source)) return result;
  for (const [key, [name, kind]] of Object.entries(fields)) {
    const value = getEgernXhttpValue(source[key], kind);
    if (value !== void 0) result[name] = value;
  }
  return result;
}
function getEgernXhttpExtra(source, reuseSettings, downloadSettings) {
  const extra = getEgernXhttpFields(source, EGERN_XHTTP_EXTRA_FIELDS);
  const xmux = getEgernXhttpFields(reuseSettings, EGERN_XHTTP_XMUX_FIELDS);
  if (Object.keys(xmux).length > 0) extra.xmux = xmux;
  if (downloadSettings) extra.download_settings = downloadSettings;
  return Object.keys(extra).length > 0 ? extra : void 0;
}
function getEgernXhttpAlpn(alpn, tls, reality, mihomo2 = false) {
  const list = (Array.isArray(alpn) ? alpn : []).map((item) => `${item}`.trim().toLowerCase()).filter((item) => item.length > 0);
  if (mihomo2 && !tls && !(list.length === 1 && ["http/1.1", "h3"].includes(list[0]))) {
    return "h2";
  }
  if (list.length !== 1) return void 0;
  const [only] = list;
  if (only === "h3") return tls && !reality ? "h3" : void 0;
  return ["h2", "http/1.1"].includes(only) ? only : void 0;
}
function getEgernXhttpHttpVersion(tls, reality, alpn) {
  if (reality) return "h2";
  if (tls) return ["http/1.1", "h3"].includes(alpn) ? alpn : "h2";
  return alpn === "h2" ? "h2" : "http/1.1";
}
function getExplicitSni(proxy) {
  return proxy.sni === proxy._auto_sni ? void 0 : proxy.sni;
}
function getEgernXhttpDownloadSettings(proxy, opts) {
  const download = opts["download-settings"];
  if (!isPlainObject(download)) return void 0;
  if (download.plugin === "shadow-tls" || isPlainObject(download["shadow-tls-opts"])) {
    throw new Error(
      "XHTTP download-settings with ShadowTLS is not supported"
    );
  }
  const inherit = proxy._mihomo_xhttp_download === true;
  const pick = (key, nodeValue) => download[key] ?? (inherit ? nodeValue : void 0);
  const address = getNonEmptyValue(download.server) ?? (inherit ? proxy.server : void 0);
  if (address == null) return void 0;
  const port = getPort(download.port) ?? (inherit ? getPort(proxy.port) : void 0);
  if (port == null) {
    throw new Error("XHTTP download-settings require a port");
  }
  const downloadReality = download["reality-opts"];
  const reality = downloadReality != null ? inherit && isPlainObject(downloadReality) && downloadReality["public-key"] === "" ? void 0 : getEgernXhttpReality(download) : inherit ? getEgernXhttpReality(proxy) : void 0;
  const tls = Boolean(pick("tls", proxy.tls)) || reality != null;
  const fingerprint = getFingerprintSha256({
    "tls-fingerprint": download["tls-fingerprint"] ?? download.fingerprint ?? (inherit ? proxy["tls-fingerprint"] : void 0)
  });
  return compact({
    address,
    port,
    path: getNonEmptyValue(pick("path", opts.path)),
    host: getNonEmptyValue(pick("host", opts.host)),
    headers: getEgernHeaders(pick("headers", opts.headers)),
    tls,
    // mihomo 只继承节点上写明的 servername，两边都没写时用下行自己的地址
    sni: tls ? getNonEmptyValue(
      download.servername ?? download.sni ?? (inherit ? getExplicitSni(proxy) : void 0)
    ) : void 0,
    reality,
    alpn: getEgernXhttpAlpn(
      pick("alpn", proxy.alpn),
      tls,
      reality,
      inherit
    ),
    skip_tls_verify: tls ? pick("skip-cert-verify", proxy["skip-cert-verify"]) : void 0,
    fingerprint_sha256: tls && !reality ? fingerprint : void 0,
    // mihomo 的下行只有自己的 reuse-settings，填充等其余各项沿用节点本身
    extra: getEgernXhttpExtra(
      inherit ? opts : download,
      pick("reuse-settings", opts["reuse-settings"])
    )
  });
}
function getEgernXhttpTransport(proxy, original) {
  const opts = isPlainObject(proxy["xhttp-opts"]) ? proxy["xhttp-opts"] : {};
  const mode = getNonEmptyValue(opts.mode);
  if (mode != null && !EGERN_XHTTP_MODES.includes(mode)) {
    throw new Error(`XHTTP mode ${mode} is not supported`);
  }
  const reality = getEgernXhttpReality(proxy);
  const tls = Boolean(proxy.tls) || reality != null;
  let alpn = getEgernXhttpAlpn(
    proxy.alpn,
    tls,
    reality,
    original._mihomo_xhttp === true
  );
  if (["stream-up", "stream-one"].includes(mode) && getEgernXhttpHttpVersion(tls, reality, alpn) === "http/1.1") {
    if (alpn === "http/1.1") {
      throw new Error(
        `XHTTP mode ${mode} is not supported over HTTP/1.1`
      );
    }
    alpn = "h2";
  }
  const parkedInterval = original._extra_unsupported?.scMinPostsIntervalMs;
  const extraOpts = opts["sc-min-posts-interval-ms"] == null && parkedInterval != null ? { ...opts, "sc-min-posts-interval-ms": parkedInterval } : opts;
  return {
    xhttp: compact({
      path: getNonEmptyValue(opts.path),
      host: getNonEmptyValue(opts.host),
      mode,
      headers: getEgernHeaders(opts.headers),
      // Egern 的 xhttp 缺省走 TLS，明文要写 tls: false
      tls,
      sni: tls ? proxy.sni : void 0,
      reality,
      alpn,
      skip_tls_verify: tls ? proxy["skip-cert-verify"] : void 0,
      extra: getEgernXhttpExtra(
        extraOpts,
        opts["reuse-settings"],
        getEgernXhttpDownloadSettings(original, opts)
      )
    })
  };
}
var EGERN_SSR_METHODS = [
  "none",
  "dummy",
  "rc4-md5",
  "aes-128-cfb",
  "aes-192-cfb",
  "aes-256-cfb",
  "aes-128-ctr",
  "aes-192-ctr",
  "aes-256-ctr",
  "chacha20",
  "chacha20-ietf",
  "xchacha20"
];
var EGERN_SSR_PROTOCOLS = [
  "origin",
  "auth_sha1_v4",
  "auth_aes128_md5",
  "auth_aes128_sha1",
  "auth_chain_a",
  "auth_chain_b"
];
var EGERN_SSR_OBFS = [
  "plain",
  "http_simple",
  "http_post",
  "random_head",
  "tls1.2_ticket_auth",
  "tls1.2_ticket_fastauth"
];
function normalizeSsrPlugin(value) {
  if (value == null) return void 0;
  const normalized = `${value}`.trim().toLowerCase();
  return normalized.length > 0 ? normalized : void 0;
}
function normalizeSsrMethod(cipher) {
  const method = normalizeSsrPlugin(cipher);
  return method === "plain" ? "none" : method;
}
function isEgernSsr(proxy) {
  if (!EGERN_SSR_METHODS.includes(normalizeSsrMethod(proxy.cipher))) {
    return false;
  }
  const protocol = normalizeSsrPlugin(proxy.protocol);
  if (protocol != null && !EGERN_SSR_PROTOCOLS.includes(protocol)) {
    return false;
  }
  const obfs = normalizeSsrPlugin(proxy.obfs);
  return obfs == null || EGERN_SSR_OBFS.includes(obfs);
}
function getFirstHeaderValue(headers, ...keys) {
  for (const key of keys) {
    const value = getFirstValue(headers?.[key]);
    if (value) return value;
  }
  return void 0;
}
function getFirstH2Host(h2Opts) {
  return getFirstValue(h2Opts?.host) || getFirstHeaderValue(h2Opts?.headers, "host", "Host");
}
function getH2Headers(h2Opts) {
  const headers = {};
  if (h2Opts?.headers && typeof h2Opts.headers === "object" && !Array.isArray(h2Opts.headers)) {
    for (const [key, value] of Object.entries(h2Opts.headers)) {
      if (/^host$/i.test(key)) continue;
      const headerValue = getFirstValue(value);
      if (headerValue != null) {
        headers[key] = headerValue;
      }
    }
  }
  const host = getFirstH2Host(h2Opts);
  if (host) {
    headers.Host = host;
  }
  return Object.keys(headers).length > 0 ? headers : void 0;
}
function getFirstValue(value) {
  if (Array.isArray(value)) return value[0];
  if (value != null) return value;
  return void 0;
}
function getFingerprintSha256(proxy) {
  const fingerprint = proxy?.["tls-fingerprint"];
  if (typeof fingerprint !== "string") return void 0;
  const trimmedFingerprint = fingerprint.trim();
  return trimmedFingerprint.length > 0 ? trimmedFingerprint : void 0;
}
function supportsRootFingerprintSha256(original, proxy) {
  return ["anytls", "https", "hysteria2", "trojan", "tuic"].includes(
    original.type
  ) || original.type === "socks5" && proxy.type === "socks5_tls" || original.type === "http" && proxy.type === "https";
}
function addTransportFingerprintSha256(transport, fingerprintSha256) {
  if (!transport) return;
  for (const key of ["grpc", "http2", "tls", "wss", "http_upgrade_tls"]) {
    if (transport[key]) {
      transport[key].fingerprint_sha256 = fingerprintSha256;
    }
  }
  if (transport.xhttp?.tls && !transport.xhttp.reality) {
    transport.xhttp.fingerprint_sha256 = fingerprintSha256;
  }
}

// src/vendors/Sub-Store/backend/src/core/proxy-utils/producers/index.js
function JSON_Producer() {
  const type = "ALL";
  const produce2 = (proxies, type2) => type2 === "internal" ? proxies : JSON.stringify(proxies, null, 2);
  return { type, produce: produce2 };
}
var producers_default = {
  qx: QX_Producer(),
  QX: QX_Producer(),
  QuantumultX: QX_Producer(),
  surge: Surge_Producer(),
  Surge: Surge_Producer(),
  SurgeMac: SurgeMac_Producer(),
  Loon: Loon_Producer(),
  Clash: Clash_Producer(),
  clash: Clash_Producer(),
  meta: ClashMeta_Producer(),
  clashmeta: ClashMeta_Producer(),
  "clash.meta": ClashMeta_Producer(),
  "Clash.Meta": ClashMeta_Producer(),
  ClashMeta: ClashMeta_Producer(),
  mihomo: ClashMeta_Producer(),
  Mihomo: ClashMeta_Producer(),
  uri: URI_Producer(),
  URI: URI_Producer(),
  v2: V2Ray_Producer(),
  v2ray: V2Ray_Producer(),
  V2Ray: V2Ray_Producer(),
  json: JSON_Producer(),
  JSON: JSON_Producer(),
  stash: Stash_Producer(),
  Stash: Stash_Producer(),
  shadowrocket: Shadowrocket_Producer(),
  Shadowrocket: Shadowrocket_Producer(),
  ShadowRocket: Shadowrocket_Producer(),
  surfboard: Surfboard_Producer(),
  Surfboard: Surfboard_Producer(),
  singbox: singbox_Producer(),
  "sing-box": singbox_Producer(),
  egern: Egern_Producer(),
  Egern: Egern_Producer()
};

// src/index.js
var parsers = parsers_default;
var produce = producers_default;
var preprocessors = preprocessors_default;
var FETCH_TIMEOUT_MS = 1e4;
var MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
async function readTextWithLimit(response, maxBytes) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let text = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.byteLength;
    if (size > maxBytes) {
      reader.cancel().catch(() => {
      });
      throw new Error(`Response exceeds ${maxBytes} bytes`);
    }
    text += decoder.decode(value, { stream: true });
  }
}
function loadProducer(target) {
  const targetLower = target.toLowerCase();
  for (const key of Object.keys(produce)) {
    if (key.toLowerCase() === targetLower) {
      return produce[key];
    }
  }
  return null;
}
async function loadRemoteData(url, { userAgent } = {}) {
  try {
    const response = await fetch(url, {
      headers: userAgent ? { "User-Agent": userAgent } : {},
      // Covers both the response headers and the body
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
    });
    const raw = await readTextWithLimit(response, MAX_RESPONSE_BYTES);
    for (const preprocessor of preprocessors) {
      try {
        if (preprocessor.test(raw)) {
          return preprocessor.parse(raw).split("\n").map((line) => line.trim()).filter((line) => line.length > 0);
        }
      } catch (error) {
        console.error("Preprocessor error:", error);
      }
    }
    return [];
  } catch (error) {
    console.error("Failed to load remote data:", error);
    return [];
  }
}
function tryParseProxy(parser5, line) {
  try {
    if (parser5.test(line)) {
      return parser5.parse(line);
    }
  } catch {
  }
  return null;
}
function buildProxyServer(proxy, opts) {
  const server = { ...proxy, ...opts };
  if (server.name) {
    server.name = server.name.trim();
  }
  return server;
}
function parseProxyLines(lines, opts) {
  const proxyList = [];
  let lastParser = null;
  for (const line of lines) {
    if (line.length === 0) continue;
    let proxy = null;
    if (lastParser) {
      proxy = tryParseProxy(lastParser, line);
      if (proxy) {
        proxyList.push(buildProxyServer(proxy, opts));
        continue;
      }
    }
    for (const parser5 of parsers) {
      proxy = tryParseProxy(parser5, line);
      if (proxy) {
        proxyList.push(buildProxyServer(proxy, opts));
        lastParser = parser5;
        break;
      }
    }
  }
  return proxyList;
}
function produceOutput(producer, proxyList) {
  if (producer.type === "ALL") {
    return producer.produce(proxyList);
  }
  const results = [];
  for (const proxy of proxyList) {
    try {
      results.push(producer.produce(proxy, proxy.type));
    } catch {
    }
  }
  return results.join("\n");
}
async function convert(url, target, opts = {}, requestOptions = {}) {
  const producer = loadProducer(target);
  if (!producer) {
    throw new Error(`Unknown target: ${target}`);
  }
  const urls = url.split("|");
  const allLines = await Promise.all(urls.map((item) => loadRemoteData(item, requestOptions)));
  const lines = allLines.flat();
  const proxyList = parseProxyLines(lines, opts);
  return produceOutput(producer, proxyList);
}
export {
  buildProxyServer,
  convert,
  loadProducer,
  loadRemoteData,
  parseProxyLines,
  parsers,
  preprocessors,
  produce,
  produceOutput,
  tryParseProxy
};
/*! Bundled license information:

ieee754/index.js:
  (*! ieee754. BSD-3-Clause License. Feross Aboukhadijeh <https://feross.org/opensource> *)

buffer/index.js:
  (*!
   * The buffer module from node.js, for the browser.
   *
   * @author   Feross Aboukhadijeh <https://feross.org>
   * @license  MIT
   *)
*/
