import hashlib
import json
import math


class CanonicalJsonError(ValueError):
    pass


MAX_SAFE_INTEGER = 9007199254740991


def _normalize_string(value):
    out = []
    i = 0
    while i < len(value):
        code = ord(value[i])
        if 0xD800 <= code <= 0xDBFF:
            if i + 1 >= len(value):
                raise CanonicalJsonError("invalid_unicode_surrogate")
            low = ord(value[i + 1])
            if not 0xDC00 <= low <= 0xDFFF:
                raise CanonicalJsonError("invalid_unicode_surrogate")
            out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
            i += 2
            continue
        if 0xDC00 <= code <= 0xDFFF:
            raise CanonicalJsonError("invalid_unicode_surrogate")
        out.append(value[i])
        i += 1
    return "".join(out)


def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        key = _normalize_string(key)
        if key in result:
            raise CanonicalJsonError("duplicate_json_member:" + key)
        result[key] = value
    return result


def _parse_integer(token):
    value = int(token)
    if abs(value) <= MAX_SAFE_INTEGER:
        return value
    return _parse_float(token)


def _parse_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise CanonicalJsonError("non_finite_or_out_of_range_number")
    return value


def _reject_constant(value):
    raise CanonicalJsonError("non_finite_number:" + value)


def _normalize_ijson(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return _normalize_string(value)
    if isinstance(value, int):
        if abs(value) <= MAX_SAFE_INTEGER:
            return value
        return _parse_float(str(value))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalJsonError("non_finite_or_out_of_range_number")
        return value
    if isinstance(value, list):
        return [_normalize_ijson(item) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalJsonError("object_member_name_not_string")
            key = _normalize_string(key)
            if key in result:
                raise CanonicalJsonError("duplicate_json_member:" + key)
            result[key] = _normalize_ijson(item)
        return result
    raise CanonicalJsonError("unsupported_json_value:" + type(value).__name__)


def parse_request_json(raw):
    """Parse strict I-JSON input and reject ambiguity before object use."""
    if raw is None:
        raise CanonicalJsonError("empty_request")
    try:
        text = raw.decode("utf-8", "strict") if isinstance(raw, bytes) else str(raw)
        if not text.strip():
            raise CanonicalJsonError("empty_request")
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_int=_parse_integer,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
        )
        value = _normalize_ijson(value)
        if not isinstance(value, dict):
            raise CanonicalJsonError("json_object_required")
        return value
    except CanonicalJsonError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError) as e:
        raise CanonicalJsonError(str(e)) from e


def _utf16_sort_key(value):
    return value.encode("utf-16-be", "strict")


def _serialize_string(value):
    value = _normalize_string(value)
    out = ['"']
    short_escapes = {
        0x08: "\\b",
        0x09: "\\t",
        0x0A: "\\n",
        0x0C: "\\f",
        0x0D: "\\r",
    }
    for char in value:
        code = ord(char)
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif code in short_escapes:
            out.append(short_escapes[code])
        elif code <= 0x1F:
            out.append("\\u%04x" % code)
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _serialize_number(value):
    if isinstance(value, bool):
        raise CanonicalJsonError("boolean_is_not_number")
    if isinstance(value, int):
        if abs(value) <= MAX_SAFE_INTEGER:
            return str(value)
        try:
            return _serialize_number(float(value))
        except OverflowError as e:
            raise CanonicalJsonError("number_outside_ieee754_range") from e
    if not isinstance(value, float) or not math.isfinite(value):
        raise CanonicalJsonError("non_finite_or_unsupported_number")
    if value == 0.0:
        return "0"

    text = repr(value).lower()
    sign = ""
    if text.startswith("-"):
        sign, text = "-", text[1:]
    if "e" in text:
        mantissa, exponent_text = text.split("e", 1)
        exponent = int(exponent_text)
    else:
        mantissa, exponent = text, 0
    if "." in mantissa:
        integer_part, fractional_part = mantissa.split(".", 1)
    else:
        integer_part, fractional_part = mantissa, ""
    digits = integer_part + fractional_part
    decimal_position = len(integer_part) + exponent

    leading = len(digits) - len(digits.lstrip("0"))
    if leading:
        digits = digits[leading:]
        decimal_position -= leading
    digits = digits.rstrip("0") or "0"
    digit_count = len(digits)

    if digit_count <= decimal_position <= 21:
        number = digits + ("0" * (decimal_position - digit_count))
    elif 0 < decimal_position <= 21:
        number = digits[:decimal_position] + "." + digits[decimal_position:]
    elif -6 < decimal_position <= 0:
        number = "0." + ("0" * -decimal_position) + digits
    else:
        scientific_exponent = decimal_position - 1
        coefficient = digits[0]
        if digit_count > 1:
            coefficient += "." + digits[1:]
        exp_sign = "+" if scientific_exponent >= 0 else ""
        number = coefficient + "e" + exp_sign + str(scientific_exponent)
    return sign + number


def _canonicalize(value, active):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _serialize_string(value)
    if isinstance(value, (int, float)):
        return _serialize_number(value)
    if isinstance(value, list):
        identity = id(value)
        if identity in active:
            raise CanonicalJsonError("cyclic_json_value")
        active.add(identity)
        try:
            return "[" + ",".join(_canonicalize(item, active) for item in value) + "]"
        finally:
            active.remove(identity)
    if isinstance(value, dict):
        identity = id(value)
        if identity in active:
            raise CanonicalJsonError("cyclic_json_value")
        active.add(identity)
        try:
            normalized = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise CanonicalJsonError("object_member_name_not_string")
                key = _normalize_string(key)
                if key in normalized:
                    raise CanonicalJsonError("duplicate_json_member:" + key)
                normalized[key] = item
            members = []
            for key in sorted(normalized, key=_utf16_sort_key):
                members.append(_serialize_string(key) + ":" + _canonicalize(normalized[key], active))
            return "{" + ",".join(members) + "}"
        finally:
            active.remove(identity)
    raise CanonicalJsonError("unsupported_json_value:" + type(value).__name__)


def canonical_bytes(obj):
    """Return RFC 8785 JSON Canonicalization Scheme bytes for I-JSON values."""
    try:
        return _canonicalize(obj, set()).encode("utf-8", "strict")
    except CanonicalJsonError:
        raise
    except (UnicodeEncodeError, RecursionError) as e:
        raise CanonicalJsonError(str(e)) from e


def canonical_digest(obj):
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def validate_request_size(raw, max_bytes):
    if len(raw) > max_bytes:
        raise ValueError("request_too_large")
    if not raw:
        raise ValueError("empty_request")
