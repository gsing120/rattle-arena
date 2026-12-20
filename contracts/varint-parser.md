# Untrusted varint parser

## Requires
- data is a bytes object with length 0 <= len(data) <= 1024
- offset is a non-negative integer index within 0 <= offset <= len(data)
- max_bits is an integer bounded by 1 <= max_bits <= 64
- effects: none

## Ensures
- parser is total on all byte inputs: it terminates in at most 10 loop iterations without raising unhandled exceptions
- decoded value satisfies 0 <= value < (1 << max_bits) and bytes_read satisfies 1 <= bytes_read <= 10
- truncated streams, empty slices, overlong continuation chains (> 10 bytes), or values >= (1 << max_bits) are rejected with default deny and ok=False
- re-encoding a valid decoded value produces the exact canonical minimal varint byte sequence

## Failure modes
- endless continuation bytes (0x80 repeated) terminate strictly after 10 bytes with ok=False
- truncated multi-byte sequences and integer overflow beyond max_bits return ok=False with zero partial state

## Assumptions
- input bytes originate from an untrusted network peer and carry no implicit framing guarantee
