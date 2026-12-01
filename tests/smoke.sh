#!/usr/bin/env bash

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT/latest/unshc.sh"

# ARC4 argument extraction must reject ambiguous over-counts instead of looping.
if ! grep -Fq 'Ambiguous ARC4 argument addresses: more than 14 candidates.' "$SCRIPT" ||
        ! grep -Fq 'Ambiguous ARC4 argument sizes: more than 14 candidates.' "$SCRIPT"; then
        echo "FAIL: ARC4 extraction lacks over-count guards" >&2
        exit 1
fi

# Password extraction must validate bounded sizes and exact recovered byte counts.
if ! grep -Eq '^[[:space:]]*KEY_ADDR=\$\{KEY_ADDR,,\}$' "$SCRIPT" || ! grep -Eq '^[[:space:]]*KEY_SIZE=\$\{KEY_SIZE,,\}$' "$SCRIPT"; then
        echo "FAIL: password extraction does not normalize hexadecimal operands" >&2
        exit 1
fi

	# shellcheck disable=SC2016
for check in 'Extracted password size representation is too large.' \
        'Extracted password size is outside the supported range.' \
        'Extracted password data is incomplete or malformed.' \
        '[ "${#STRING}" -ne "$((KEY_SIZE_VALUE * 2))" ]'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: password extraction is missing validation: $check" >&2
                exit 1
        fi
done

# Both SHc integrity pairs must be checked by the generated C engine.
for check in 'arc4(tst1, tst1_z);' 'key(tst1, tst1_z);' 'arc4(chk1, chk1_z);' \
        'arc4(tst2, tst2_z);' 'key(tst2, tst2_z);' 'arc4(chk2, chk2_z);' \
        'memcmp(tst1, chk1, tst1_z)' 'memcmp(tst2, chk2, tst2_z)'; do
        if ! grep -Fq "$check" "$SCRIPT"; then
                echo "FAIL: missing SHc integrity check: $check" >&2
                exit 1
        fi
done

# SHc text_z includes the final NUL; emit its exact payload length without strlen truncation.
if ! grep -Fq 'text[text_z - 1] !=' "$SCRIPT" ||
        ! grep -Fq 'fwrite(text, 1, (size_t)(text_z - 1), stdout)' "$SCRIPT"; then
        echo "FAIL: generated C does not validate and write the explicit SHc text length" >&2
        exit 1
fi

# UnSHc must never launch a shell or another process from the generated C engine.
if grep -Eq '\b(execvp|execv|execl|execle|execlp|execve|system|popen)\s*\(' "$SCRIPT"; then
        echo "FAIL: generated C engine contains a process-execution primitive" >&2
        exit 1
fi
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/unshc-tests.XXXXXX") || exit 1
trap 'rm -rf -- "$TEST_TMP"' EXIT

# Missing rm must be detected before allocating a private temporary directory.
NO_RM_BIN="$TEST_TMP/no-rm-bin"
NO_RM_TMP="$TEST_TMP/no-rm-tmp"
mkdir -- "$NO_RM_BIN" "$NO_RM_TMP" || exit 1
for dependency in objdump grep cut uniq sort gcc wc awk sed tr head tail mktemp chmod getopt mv; do
        dependency_path=$(command -v "$dependency") || exit 1
        ln -s -- "$dependency_path" "$NO_RM_BIN/$dependency" || exit 1
done
if PATH="$NO_RM_BIN" TMPDIR="$NO_RM_TMP" "$SCRIPT" --help \
        >"$TEST_TMP/missing-rm.out" 2>&1; then
        echo "FAIL: script ran when required rm command was missing" >&2
        exit 1
fi
if ! grep -Fq 'required command not found: rm' "$TEST_TMP/missing-rm.out"; then
        cat "$TEST_TMP/missing-rm.out" >&2
        echo "FAIL: missing rm did not produce the expected diagnostic" >&2
        exit 1
fi
if compgen -G "$NO_RM_TMP/unshc.*" >/dev/null; then
        echo "FAIL: script allocated a temporary directory before checking rm" >&2
        exit 1
fi

# mktemp itself must be available before attempting temporary directory creation.
NO_MKTEMP_BIN="$TEST_TMP/no-mktemp-bin"
NO_MKTEMP_TMP="$TEST_TMP/no-mktemp-tmp"
mkdir -- "$NO_MKTEMP_BIN" "$NO_MKTEMP_TMP" || exit 1
for dependency in objdump grep cut rm uniq sort gcc wc awk sed tr head tail chmod getopt mv; do
        dependency_path=$(command -v "$dependency") || exit 1
        ln -s -- "$dependency_path" "$NO_MKTEMP_BIN/$dependency" || exit 1
done
if PATH="$NO_MKTEMP_BIN" TMPDIR="$NO_MKTEMP_TMP" "$SCRIPT" --help \
        >"$TEST_TMP/missing-mktemp.out" 2>&1; then
        echo "FAIL: script ran when required mktemp command was missing" >&2
        exit 1
fi
if ! grep -Fq 'required command not found: mktemp' "$TEST_TMP/missing-mktemp.out"; then
        cat "$TEST_TMP/missing-mktemp.out" >&2
        echo "FAIL: missing mktemp did not produce the expected diagnostic" >&2
        exit 1
fi
if compgen -G "$NO_MKTEMP_TMP/unshc.*" >/dev/null; then
        echo "FAIL: script allocated a temporary directory without mktemp" >&2
        exit 1
fi

# --help only needs the bootstrap tools, not objdump, GCC or text utilities.
HELP_MINIMAL_BIN="$TEST_TMP/help-minimal-bin"
HELP_MINIMAL_TMP="$TEST_TMP/help-minimal-tmp"
mkdir -- "$HELP_MINIMAL_BIN" "$HELP_MINIMAL_TMP" || exit 1
for dependency in mktemp rm getopt; do
        dependency_path=$(command -v "$dependency") || exit 1
        ln -s -- "$dependency_path" "$HELP_MINIMAL_BIN/$dependency" || exit 1
done
if ! PATH="$HELP_MINIMAL_BIN" TMPDIR="$HELP_MINIMAL_TMP" "$SCRIPT" --help \
        >"$TEST_TMP/minimal-help.out" 2>&1; then
        cat "$TEST_TMP/minimal-help.out" >&2
        echo "FAIL: --help required non-bootstrap processing dependencies" >&2
        exit 1
fi
if ! grep -Fq 'Usage :' "$TEST_TMP/minimal-help.out"; then
        echo "FAIL: minimal-dependency --help did not print usage" >&2
        exit 1
fi

# Exercise the actual generated key() implementation across 256-byte boundaries.
KEY_TEST_C="$TEST_TMP/key-boundary-test.c"
KEY_TEST_BIN="$TEST_TMP/key-boundary-test"
cat > "$KEY_TEST_C" <<'EOF'
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static unsigned char stte[256], indx, kndx;

void stte_0(void)
{
        indx = kndx = 0;
        do {
                stte[indx] = indx;
        } while (++indx);
}
EOF
awk '
        /^void key\(void \* str, int len\)$/ { capture = 1 }
        capture { print }
        capture && /^}/ { exit }
' "$SCRIPT" >> "$KEY_TEST_C" || exit 1
cat >> "$KEY_TEST_C" <<'EOF'

static void reference_key(unsigned char state[256], unsigned char *index,
        unsigned char *key_index, const unsigned char *data, size_t length)
{
        size_t offset = 0;

        while (length > 0) {
                unsigned int remaining_steps = 256U - *index;

                for (unsigned int step = 0; step < remaining_steps; step++) {
                        unsigned char tmp = state[*index];
                        *key_index += tmp;
                        *key_index += data[offset + (*index % length)];
                        state[*index] = state[*key_index];
                        state[*key_index] = tmp;
                        (*index)++;
                }
                if (length <= 256)
                        break;
                offset += 256;
                length -= 256;
        }
}

int main(void)
{
        const size_t lengths[] = {1, 255, 256, 257, 511, 512, 513, 1024};
        const unsigned char starts[] = {0, 1, 94, 255};
        unsigned char data[1024], expected[256], expected_index, expected_key_index;

        for (size_t i = 0; i < sizeof(data); i++)
                data[i] = (unsigned char)((i * 73U + 19U) & 0xffU);

        for (size_t start = 0; start < sizeof(starts); start++) {
                for (size_t n = 0; n < sizeof(lengths) / sizeof(lengths[0]); n++) {
                        stte_0();
                        for (size_t i = 0; i < sizeof(expected); i++)
                                expected[i] = (unsigned char)i;
                        indx = starts[start];
                        expected_index = starts[start];
                        expected_key_index = 0;

                        key(data, (int)lengths[n]);
                        reference_key(expected, &expected_index, &expected_key_index,
                                data, lengths[n]);

                        if (memcmp(stte, expected, sizeof(stte)) != 0 ||
                                indx != expected_index || kndx != expected_key_index) {
                                for (size_t i = 0; i < sizeof(stte); i++) {
                                        if (stte[i] != expected[i]) {
                                                fprintf(stderr,
                                                        "first state mismatch at %zu: actual=%u expected=%u\n",
                                                        i, stte[i], expected[i]);
                                                break;
                                        }
                                }
                                fprintf(stderr,
                                        "key() mismatch at start %u, length %zu, indx=%u/%u, kndx=%u/%u\n",
                                        starts[start], lengths[n], indx, expected_index,
                                        kndx, expected_key_index);
                                return 1;
                        }
                }
        }
        return 0;
}
EOF
if ! gcc -Wall -Wextra -Wformat=2 -Werror -o "$KEY_TEST_BIN" "$KEY_TEST_C"; then
        echo "FAIL: could not compile ARC4 key boundary regression test" >&2
        exit 1
fi
if ! "$KEY_TEST_BIN"; then
        echo "FAIL: ARC4 key expansion differs across 256-byte boundaries" >&2
        exit 1
fi

# TMPDIR may itself be a relative path beginning with '-'.
TMPDIR_DASH_PARENT="$TEST_TMP/-temporary parent"
mkdir -- "$TMPDIR_DASH_PARENT" || exit 1
if ! (
        cd "$TEST_TMP" &&
                TMPDIR="-temporary parent" "$SCRIPT" --help
) >"$TEST_TMP/tmpdir-leading-dash.out" 2>&1; then
        cat "$TEST_TMP/tmpdir-leading-dash.out" >&2
        echo "FAIL: TMPDIR beginning with '-' was rejected" >&2
        exit 1
fi
if ! grep -Fq 'Usage :' "$TEST_TMP/tmpdir-leading-dash.out"; then
        echo "FAIL: help output missing when using a leading-dash TMPDIR" >&2
        exit 1
fi

# ARC4 candidate selection must match an exact call count, not "14" inside an address.
if ! grep -Fq "'\$1 == 14 { print \$2 }'" "$SCRIPT"; then
        echo "FAIL: ARC4 candidate detection does not require exactly 14 calls" >&2
        exit 1
fi
FREQUENCY_INPUT="$TEST_TMP/call-frequency.txt"
printf '%s\n' '  1 14abcdef' ' 14 400f9b' > "$FREQUENCY_INPUT" || exit 1
FREQUENCY_MATCH=$(awk '$1 == 14 { print $2 }' "$FREQUENCY_INPUT")
if [ "$FREQUENCY_MATCH" != "400f9b" ]; then
        echo "FAIL: ARC4 frequency filter accepted an address containing 14" >&2
        exit 1
fi

INPUT="$TEST_TMP/input file.sh.x"
printf 'not a real SHc binary\n' > "$INPUT" || exit 1

if "$SCRIPT" --help >"$TEST_TMP/help.out" 2>&1; then
        if ! grep -Fq 'Usage :' "$TEST_TMP/help.out"; then
                echo "FAIL: --help did not print usage" >&2
                exit 1
        fi
else
        echo "FAIL: --help returned a failure status" >&2
        exit 1
fi

# The script path is data, not a printf format string.
SPECIAL_HELP_SCRIPT="$TEST_TMP/unshc%stest.sh"
ln -s -- "$SCRIPT" "$SPECIAL_HELP_SCRIPT" || exit 1
if ! "$SPECIAL_HELP_SCRIPT" --help >"$TEST_TMP/special-name-help.out" 2>&1; then
        echo "FAIL: --help failed when the script path contained a percent sign" >&2
        exit 1
fi
if ! grep -Fq "[*] Usage : $SPECIAL_HELP_SCRIPT [OPTIONS]" "$TEST_TMP/special-name-help.out"; then
        echo "FAIL: --help did not preserve percent characters in the script path" >&2
        cat "$TEST_TMP/special-name-help.out" >&2
        exit 1
fi

# External getopt compatibility mode must not alter parsing or execute option text.
GETOPT_MARKER="$TEST_TMP/getopt command injection marker"
GETOPT_PAYLOAD="\$(touch \"$GETOPT_MARKER\")"
if ! GETOPT_COMPATIBLE=1 "$SCRIPT" --outputfile "$GETOPT_PAYLOAD" --help \
        >"$TEST_TMP/getopt-compatible.out" 2>&1; then
        cat "$TEST_TMP/getopt-compatible.out" >&2
        echo "FAIL: GETOPT_COMPATIBLE changed the command-line parser" >&2
        exit 1
fi
if [ -e "$GETOPT_MARKER" ]; then
        echo "FAIL: option text was evaluated as a command" >&2
        exit 1
fi

if "$SCRIPT" --definitely-invalid "$INPUT" >"$TEST_TMP/invalid.out" 2>&1; then
        echo "FAIL: unknown option was accepted" >&2
        exit 1
fi

if "$SCRIPT" -- "$INPUT" "$INPUT" >"$TEST_TMP/extra-positional.out" 2>&1; then
        echo "FAIL: extra positional input after -- was accepted" >&2
        exit 1
fi
if ! grep -Fq "Unexpected extra argument: [$INPUT]" "$TEST_TMP/extra-positional.out"; then
        echo "FAIL: extra positional input after -- produced the wrong diagnostic" >&2
        cat "$TEST_TMP/extra-positional.out" >&2
        exit 1
fi

EXTRA_INPUT="$TEST_TMP/second positional input"
if "$SCRIPT" "$INPUT" -- "$EXTRA_INPUT" >"$TEST_TMP/extra-after-input.out" 2>&1; then
        echo "FAIL: an extra positional input after an existing input was accepted" >&2
        exit 1
fi
if ! grep -Fq "Unexpected extra argument: [$EXTRA_INPUT]" "$TEST_TMP/extra-after-input.out"; then
        echo "FAIL: extra positional input after an existing input was not identified correctly" >&2
        cat "$TEST_TMP/extra-after-input.out" >&2
        exit 1
fi

if "$SCRIPT" --arc4 'not-hex' "$INPUT" >"$TEST_TMP/offset.out" 2>&1; then
        echo "FAIL: non-hexadecimal ARC4 offset was accepted" >&2
        exit 1
fi
if ! grep -Fq 'Invalid ARC4 offset' "$TEST_TMP/offset.out"; then
        echo "FAIL: invalid ARC4 offset did not produce the expected diagnostic" >&2
        exit 1
fi

# Required option values must not silently fall back to defaults when empty.
for empty_option in --arc4 --dumpfile --stringfile --outputfile; do
        empty_option_log="$TEST_TMP/empty-${empty_option#--}.out"
        if "$SCRIPT" "$empty_option" "" "$INPUT" >"$empty_option_log" 2>&1; then
                echo "FAIL: empty value for $empty_option was accepted" >&2
                exit 1
        fi
        if ! grep -Fq "Empty value for option: [$empty_option]" "$empty_option_log"; then
                echo "FAIL: empty value for $empty_option produced the wrong diagnostic" >&2
                cat "$empty_option_log" >&2
                exit 1
        fi
done

if "$SCRIPT" --arc4 '00000000000000000' "$INPUT" >"$TEST_TMP/oversized-offset.out" 2>&1; then
        echo "FAIL: oversized ARC4 offset was accepted" >&2
        exit 1
fi
if ! grep -Fq 'Invalid ARC4 offset' "$TEST_TMP/oversized-offset.out"; then
        echo "FAIL: oversized ARC4 offset did not produce the expected diagnostic" >&2
        exit 1
fi

# Functional regression fixture: a real SHc 3.8.9b binary.
FIXTURE="$ROOT/sample/test.sh.x"
FIXTURE_COPY="$TEST_TMP/sample binary.sh.x"
OUTPUT="$TEST_TMP/recovered source.sh"
cp -- "$FIXTURE" "$FIXTURE_COPY" || exit 1

# An input filename beginning with '-' is valid after the option terminator.
LEADING_DASH_INPUT="$TEST_TMP/-sample binary.sh.x"
LEADING_DASH_INPUT_OUTPUT="$TEST_TMP/recovered from leading-dash input.sh"
cp -- "$FIXTURE" "$LEADING_DASH_INPUT" || exit 1
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" --outputfile "$LEADING_DASH_INPUT_OUTPUT" -- "-sample binary.sh.x"
) >"$TEST_TMP/leading-dash-input.out" 2>&1; then
        cat "$TEST_TMP/leading-dash-input.out" >&2
        echo "FAIL: input filename beginning with '-' was rejected after --" >&2
        exit 1
fi
if ! cmp -s "$ROOT/sample/test.sh" "$LEADING_DASH_INPUT_OUTPUT"; then
        echo "FAIL: leading-dash input filename recovered incorrect source" >&2
        exit 1
fi

# GNU getopt quoting must preserve literal single quotes in input paths.
QUOTED_INPUT="$TEST_TMP/sample 'quoted'.sh.x"
QUOTED_OUTPUT="$TEST_TMP/recovered from quoted input.sh"
cp -- "$FIXTURE" "$QUOTED_INPUT" || exit 1
if ! "$SCRIPT" "$QUOTED_INPUT" --outputfile "$QUOTED_OUTPUT" \
        >"$TEST_TMP/quoted-input.out" 2>&1; then
        cat "$TEST_TMP/quoted-input.out" >&2
        echo "FAIL: input filename containing a single quote was not preserved" >&2
        exit 1
fi
if ! cmp -s "$ROOT/sample/test.sh" "$QUOTED_OUTPUT"; then
        echo "FAIL: single-quoted input filename recovered incorrect source" >&2
        exit 1
fi

if ! "$SCRIPT" "$FIXTURE_COPY" --outputfile "$OUTPUT" >"$TEST_TMP/decrypt.out" 2>&1; then
        cat "$TEST_TMP/decrypt.out" >&2
        echo "FAIL: decryption of the bundled SHc fixture failed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$OUTPUT"; then
        echo "FAIL: recovered source does not contain expected fixture text" >&2
        exit 1
fi
if ! cmp -s "$ROOT/sample/test.sh" "$OUTPUT"; then
        echo "FAIL: recovered source differs from the original fixture byte-for-byte" >&2
        exit 1
fi
if ! cmp -s "$FIXTURE" "$FIXTURE_COPY"; then
        echo "FAIL: input fixture was modified" >&2
        exit 1
fi

# The documented default output name must remove only the .sh.x suffix.
DEFAULT_INPUT="$TEST_TMP/default output name.sh.x"
DEFAULT_OUTPUT="$TEST_TMP/default output name.sh"
cp -- "$FIXTURE" "$DEFAULT_INPUT" || exit 1
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" "default output name.sh.x"
) >"$TEST_TMP/default-output-name.out" 2>&1; then
        cat "$TEST_TMP/default-output-name.out" >&2
        echo "FAIL: recovery without --outputfile failed" >&2
        exit 1
fi
if ! cmp -s "$ROOT/sample/test.sh" "$DEFAULT_OUTPUT"; then
        echo "FAIL: default output name or recovered source was incorrect" >&2
        exit 1
fi

# User-supplied dump files must survive cleanup, even when their paths contain spaces.
USER_DUMP="$TEST_TMP/user supplied dump.txt"
USER_STRINGS="$TEST_TMP/user supplied strings.txt"
USER_DUMP_OUTPUT="$TEST_TMP/recovered from supplied dumps.sh"
objdump -D "$FIXTURE_COPY" > "$USER_DUMP" || exit 1
objdump -s "$FIXTURE_COPY" > "$USER_STRINGS" || exit 1
USER_DUMP_BACKUP="$TEST_TMP/original user dump.txt"
USER_STRINGS_BACKUP="$TEST_TMP/original user strings.txt"
cp -- "$USER_DUMP" "$USER_DUMP_BACKUP" || exit 1
cp -- "$USER_STRINGS" "$USER_STRINGS_BACKUP" || exit 1

if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$USER_DUMP_OUTPUT" >"$TEST_TMP/supplied-dumps.out" 2>&1; then
        cat "$TEST_TMP/supplied-dumps.out" >&2
        echo "FAIL: decryption using supplied dump files failed" >&2
        exit 1
fi
if ! cmp -s "$USER_DUMP_BACKUP" "$USER_DUMP" ||
        ! cmp -s "$USER_STRINGS_BACKUP" "$USER_STRINGS"; then
        echo "FAIL: user-supplied dump files were modified or removed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$USER_DUMP_OUTPUT"; then
        echo "FAIL: supplied-dump recovery lacks expected source text" >&2
        exit 1
fi

# POSIXLY_CORRECT must not break the documented option-after-input syntax.
POSIX_OUTPUT="$TEST_TMP/recovered with POSIXLY_CORRECT.sh"
if ! POSIXLY_CORRECT=1 "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$POSIX_OUTPUT" \
        >"$TEST_TMP/posixly-correct.out" 2>&1; then
        cat "$TEST_TMP/posixly-correct.out" >&2
        echo "FAIL: POSIXLY_CORRECT changed the documented CLI argument order" >&2
        exit 1
fi
if ! cmp -s "$ROOT/sample/test.sh" "$POSIX_OUTPUT"; then
        echo "FAIL: POSIXLY_CORRECT run recovered incorrect source" >&2
        exit 1
fi

# User-supplied dump paths beginning with '-' must not be parsed as grep options.
LEADING_DASH_DUMP="$TEST_TMP/-user dump.txt"
LEADING_DASH_STRINGS="$TEST_TMP/-user strings.txt"
LEADING_DASH_DUMP_OUTPUT="$TEST_TMP/recovered from leading-dash dumps.sh"
cp -- "$USER_DUMP" "$LEADING_DASH_DUMP" || exit 1
cp -- "$USER_STRINGS" "$LEADING_DASH_STRINGS" || exit 1
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" "$FIXTURE_COPY" --dumpfile="-user dump.txt" \
                        --stringfile="-user strings.txt" \
                        --outputfile="$LEADING_DASH_DUMP_OUTPUT"
) >"$TEST_TMP/leading-dash-dumps.out" 2>&1; then
        cat "$TEST_TMP/leading-dash-dumps.out" >&2
        echo "FAIL: supplied dump paths beginning with '-' were rejected" >&2
        exit 1
fi
if ! cmp -s "$ROOT/sample/test.sh" "$LEADING_DASH_DUMP_OUTPUT"; then
        echo "FAIL: leading-dash supplied dumps recovered incorrect source" >&2
        exit 1
fi

# An output path beginning with '-' must be treated as a path, not an mktemp option.
LEADING_DASH_OUTPUT="$TEST_TMP/-recovered source.sh"
if ! (
        cd "$TEST_TMP" &&
                "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" \
                        --stringfile "$USER_STRINGS" --outputfile=-recovered\ source.sh
) >"$TEST_TMP/leading-dash-output.out" 2>&1; then
        cat "$TEST_TMP/leading-dash-output.out" >&2
        echo "FAIL: output path beginning with '-' was rejected" >&2
        exit 1
fi
if ! cmp -s "$ROOT/sample/test.sh" "$LEADING_DASH_OUTPUT"; then
        echo "FAIL: leading-dash output path recovered incorrect source" >&2
        exit 1
fi

# Explicit ARC4 offsets are case-insensitive hexadecimal input.
ARC4_OFFSET=$(grep -m 1 'ARC4 address call candidate' "$TEST_TMP/decrypt.out" | sed 's/.*0x//; s/].*//')
if [ -z "$ARC4_OFFSET" ]; then
        echo "FAIL: automatic ARC4 detection did not report its candidate" >&2
        cat "$TEST_TMP/decrypt.out" >&2
        exit 1
fi
UPPER_OUTPUT="$TEST_TMP/recovered with uppercase offset.sh"
if ! "$SCRIPT" "$FIXTURE_COPY" --arc4 "${ARC4_OFFSET^^}" \
        --dumpfile "$USER_DUMP" --stringfile "$USER_STRINGS" \
        --outputfile "$UPPER_OUTPUT" >"$TEST_TMP/uppercase-offset.out" 2>&1; then
        cat "$TEST_TMP/uppercase-offset.out" >&2
        echo "FAIL: uppercase ARC4 offset was not accepted" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$UPPER_OUTPUT"; then
        echo "FAIL: uppercase ARC4 offset recovered incorrect source" >&2
        exit 1
fi

# Uppercase disassembly mnemonics and hexadecimal operands must be parsed too.
UPPER_DUMP="$TEST_TMP/uppercase disassembly.txt"
UPPER_DUMP_OUTPUT="$TEST_TMP/recovered from uppercase disassembly.sh"
tr '[:lower:]' '[:upper:]' < "$USER_DUMP" > "$UPPER_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$UPPER_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$UPPER_DUMP_OUTPUT" \
        >"$TEST_TMP/uppercase-disassembly.out" 2>&1; then
        cat "$TEST_TMP/uppercase-disassembly.out" >&2
        echo "FAIL: recovery using uppercase disassembly failed" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$UPPER_DUMP_OUTPUT"; then
        echo "FAIL: uppercase disassembly recovered incorrect source" >&2
        exit 1
fi

# Ordered ARC4 operands must remain guarded by the two runtime integrity checks.
# Repoint the final check buffer at the preceding test buffer without changing
# the candidate count; extraction must not emit a recovered file.
CALL_PATTERN="(^|[[:space:]])call[q]?[[:space:]]+\\*?(0[xX])?${ARC4_OFFSET}([^[:xdigit:]]|$)"
for context in 2 3 4 5 6 7 8 9; do
        mapfile -t ARC4_ADDRS < <(
                grep -iB "$context" -E "$CALL_PATTERN" "$USER_DUMP" |
                        grep -ivE "$CALL_PATTERN" |
                        grep -Eio "0x[[:xdigit:]]{6,}" |
                        tr "[:upper:]" "[:lower:]"
        )
        if [ "${#ARC4_ADDRS[@]}" -eq 14 ]; then
                break
        fi
done
SIZE_CONTEXT=""
for context in 2 3 4 5 6 7 8 9; do
        mapfile -t ARC4_SIZES < <(
                grep -iB "$context" -E "$CALL_PATTERN" "$USER_DUMP" |
                        grep -ivE "$CALL_PATTERN" |
                        grep -Eio "0[xX][[:xdigit:]]+([,]|$)" |
                        grep -Eio "0[xX][[:xdigit:]]+" |
                        grep -Eiv "0[xX][[:xdigit:]]{6,}" |
                        tr "[:upper:]" "[:lower:]"
        )
        if [ "${#ARC4_SIZES[@]}" -eq 14 ]; then
                SIZE_CONTEXT=$context
                break
        fi
done
if [ "${#ARC4_ADDRS[@]}" -ne 14 ] || [ "${#ARC4_SIZES[@]}" -ne 14 ]; then
        echo "FAIL: unable to reproduce the 14 ordered ARC4 argument candidates" >&2
        exit 1
fi

CORRUPT_ADDR_DUMP="$TEST_TMP/corrupted final ARC4 address.txt"
CORRUPT_ADDR_OUTPUT="$TEST_TMP/no output after corrupted final address.sh"
if ! awk -v old="${ARC4_ADDRS[13]}" -v new="${ARC4_ADDRS[12]}" '
        BEGIN { old = tolower(old); new = tolower(new) }
        {
                if (!changed && index(tolower($0), old)) {
                        sub(old, new, $0)
                        changed = 1
                }
                print
        }
        END { if (!changed) exit 1 }
' "$USER_DUMP" > "$CORRUPT_ADDR_DUMP"; then
        echo "FAIL: could not construct the corrupted ARC4 address fixture" >&2
        exit 1
fi
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$CORRUPT_ADDR_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$CORRUPT_ADDR_OUTPUT" \
        >"$TEST_TMP/corrupted-address.out" 2>&1; then
        echo "FAIL: corrupted final ARC4 address passed both integrity checks" >&2
        exit 1
fi
if [ -e "$CORRUPT_ADDR_OUTPUT" ] ||
        ! grep -Fq 'Decrypted source integrity check failed.' "$TEST_TMP/corrupted-address.out"; then
        cat "$TEST_TMP/corrupted-address.out" >&2
        echo "FAIL: corrupted ARC4 address did not fail safely at source integrity validation" >&2
        exit 1
fi
if compgen -G "${CORRUPT_ADDR_OUTPUT}.tmp.*" >/dev/null; then
        echo "FAIL: corrupted ARC4 address left a temporary output file" >&2
        exit 1
fi

# The text buffer is the twelfth ARC4 argument. Replacing its size with opts_z
# (the eleventh argument) shifts the RC4 stream and must fail the second check.
CORRUPT_SIZE_DUMP="$TEST_TMP/corrupted text size.txt"
CORRUPT_SIZE_OUTPUT="$TEST_TMP/no output after corrupted text size.sh"
if [ "${ARC4_SIZES[10]}" = "${ARC4_SIZES[11]}" ]; then
        echo "FAIL: fixture cannot distinguish opts_z from text_z" >&2
        exit 1
fi
ARC4_SIZE_CONTEXT="$TEST_TMP/ARC4 size context.txt"
grep -iB "$SIZE_CONTEXT" -E "$CALL_PATTERN" "$USER_DUMP" |
        grep -ivE "$CALL_PATTERN" > "$ARC4_SIZE_CONTEXT" || exit 1
TEXT_SIZE_LINE=$(awk '
        {
                rest = $0
                while (match(rest, /0[xX][[:xdigit:]]+([,]|$)/)) {
                        token = substr(rest, RSTART, RLENGTH)
                        value = token
                        sub(/,$/, "", value)
                        if (length(value) - 2 < 6) {
                                seen++
                                if (seen == 12) {
                                        print $0
                                        exit
                                }
                        }
                        rest = substr(rest, RSTART + RLENGTH)
                }
        }
' "$ARC4_SIZE_CONTEXT")
if [ -z "$TEXT_SIZE_LINE" ] || [ "$(grep -Fxc -- "$TEXT_SIZE_LINE" "$USER_DUMP")" -ne 1 ]; then
        echo "FAIL: could not identify a unique text-size instruction in the ARC4 context" >&2
        exit 1
fi
if ! awk -v target_line="$TEXT_SIZE_LINE" -v old="${ARC4_SIZES[11]}" \
        -v replacement="${ARC4_SIZES[10]}" '
        BEGIN { old = tolower(old) }
        !changed && $0 == target_line {
                rest = $0
                output = ""
                while (match(rest, /0[xX][[:xdigit:]]+([,]|$)/)) {
                        prefix = substr(rest, 1, RSTART - 1)
                        token = substr(rest, RSTART, RLENGTH)
                        value = token
                        sub(/,$/, "", value)
                        if (tolower(value) == old) {
                                suffix = (substr(token, length(token), 1) == "," ? "," : "")
                                token = replacement suffix
                                changed = 1
                        }
                        output = output prefix token
                        rest = substr(rest, RSTART + RLENGTH)
                }
                print output rest
                next
        }
        { print }
        END { if (!changed) exit 1 }
' "$USER_DUMP" > "$CORRUPT_SIZE_DUMP"; then
        echo "FAIL: could not construct the corrupted text-size fixture" >&2
        exit 1
fi
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$CORRUPT_SIZE_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$CORRUPT_SIZE_OUTPUT" \
        >"$TEST_TMP/corrupted-size.out" 2>&1; then
        echo "FAIL: corrupted text size passed both integrity checks" >&2
        exit 1
fi
if [ -e "$CORRUPT_SIZE_OUTPUT" ] ||
        ! grep -Fq 'Decrypted source integrity check failed.' "$TEST_TMP/corrupted-size.out"; then
        cat "$TEST_TMP/corrupted-size.out" >&2
        echo "FAIL: corrupted text size did not fail safely at source integrity validation" >&2
        exit 1
fi
if compgen -G "${CORRUPT_SIZE_OUTPUT}.tmp.*" >/dev/null; then
        echo "FAIL: corrupted text size left a temporary output file" >&2
        exit 1
fi

# The "call" substring inside "syscall" is not a function-call mnemonic.
SYSCALL_DUMP="$TEST_TMP/syscall mnemonic disassembly.txt"
SYSCALL_OUTPUT="$TEST_TMP/recovered with syscall decoys.sh"
{
        for ((n = 0; n < 14; n++)); do
                printf '  %06x: syscall 0x000001\n' "$((0x200000 + n))"
        done
        cat "$USER_DUMP"
} > "$SYSCALL_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$SYSCALL_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$SYSCALL_OUTPUT" \
        >"$TEST_TMP/syscall-decoys.out" 2>&1; then
        cat "$TEST_TMP/syscall-decoys.out" >&2
        echo "FAIL: syscall decoys interfered with ARC4 call detection" >&2
        exit 1
fi
if grep -Fq 'ARC4 address call candidate : [0x000001]' "$TEST_TMP/syscall-decoys.out"; then
        echo "FAIL: syscall mnemonic was misidentified as a call instruction" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$SYSCALL_OUTPUT"; then
        echo "FAIL: syscall-decoy disassembly recovered incorrect source" >&2
        exit 1
fi

# ARC4 call annotations may contain unrelated hexadecimal symbol offsets.
# Only the first hexadecimal operand after the call mnemonic is its target.
ANNOTATED_DUMP="$TEST_TMP/call annotation offsets.txt"
ANNOTATED_OUTPUT="$TEST_TMP/recovered from annotated calls.sh"
sed -E "/call.*${ARC4_OFFSET}/ s/$/ <arc4+0xffffff>/" "$USER_DUMP" > "$ANNOTATED_DUMP" || exit 1
if [ "$(grep -cF '<arc4+0xffffff>' "$ANNOTATED_DUMP")" -ne 14 ]; then
        echo "FAIL: did not annotate all 14 ARC4 call instructions" >&2
        exit 1
fi
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$ANNOTATED_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$ANNOTATED_OUTPUT" \
        >"$TEST_TMP/annotated-calls.out" 2>&1; then
        cat "$TEST_TMP/annotated-calls.out" >&2
        echo "FAIL: recovery with hexadecimal call annotations failed" >&2
        exit 1
fi
if ! grep -Fq "ARC4 address call candidate : [0x${ARC4_OFFSET}]" "$TEST_TMP/annotated-calls.out" ||
        [ "$(grep -c 'ARC4 address call candidate' "$TEST_TMP/annotated-calls.out")" -ne 1 ]; then
        cat "$TEST_TMP/annotated-calls.out" >&2
        echo "FAIL: parser treated a hexadecimal symbol offset as the ARC4 call target" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$ANNOTATED_OUTPUT"; then
        echo "FAIL: annotated call disassembly recovered incorrect source" >&2
        exit 1
fi

# A longer call target sharing the ARC4 address as a prefix is not an ARC4 call.
PREFIX_DUMP="$TEST_TMP/prefix-collision disassembly.txt"
PREFIX_OUTPUT="$TEST_TMP/recovered after prefix collision.sh"
{
        printf '  000000: mov DWORD PTR [rsp+0x4],0x10\n'
        printf '  000001: mov edi,0xdead00\n'
        printf '  000002: call %sf\n' "$ARC4_OFFSET"
        cat "$USER_DUMP"
} > "$PREFIX_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$PREFIX_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$PREFIX_OUTPUT" \
        >"$TEST_TMP/prefix-collision.out" 2>&1; then
        cat "$TEST_TMP/prefix-collision.out" >&2
        echo "FAIL: prefix-collision call confused ARC4 argument extraction" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$PREFIX_OUTPUT"; then
        echo "FAIL: prefix-collision disassembly recovered incorrect source" >&2
        exit 1
fi

# Intel-syntax disassembly is another supported GNU objdump presentation.
INTEL_DUMP="$TEST_TMP/intel syntax dump.txt"
INTEL_OUTPUT="$TEST_TMP/recovered from intel syntax.sh"
if objdump -D -M intel "$FIXTURE_COPY" > "$INTEL_DUMP" 2>"$TEST_TMP/intel-objdump.err"; then
        if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$INTEL_DUMP" \
                --stringfile "$USER_STRINGS" --outputfile "$INTEL_OUTPUT" \
                >"$TEST_TMP/intel-recovery.out" 2>&1; then
                cat "$TEST_TMP/intel-recovery.out" >&2
                echo "FAIL: recovery using Intel-syntax disassembly failed" >&2
                exit 1
        fi
        if ! grep -Fq "I'm a super critical and private script !" "$INTEL_OUTPUT"; then
                echo "FAIL: Intel-syntax disassembly recovered incorrect source" >&2
                exit 1
        fi
else
        echo "FAIL: GNU objdump does not support Intel syntax on this runner" >&2
        cat "$TEST_TMP/intel-objdump.err" >&2
        exit 1
fi

# A failed high-address ARC4 candidate must not hide a later valid candidate.
FALLBACK_DUMP="$TEST_TMP/decoy candidate before valid disassembly.txt"
FALLBACK_OUTPUT="$TEST_TMP/recovered after decoy candidate.sh"
{
        for ((n = 0; n < 14; n++)); do
                if [ "$n" -lt 3 ]; then
                        DECOY_ADDR=${ARC4_ADDRS[$n]}
                        DECOY_SIZE=${ARC4_SIZES[$n]}
                else
                        DECOY_ADDR=0xdead00
                        DECOY_SIZE=0x10
                fi
                printf '  %06x: mov DWORD PTR [rsp+0x4],%s\n' \
                        "$((0x100000 + n * 3))" "$DECOY_SIZE"
                printf '  %06x: mov edi,%s\n' "$((0x100001 + n * 3))" "$DECOY_ADDR"
                printf '  %06x: call 0xffffff\n' "$((0x100002 + n * 3))"
        done
        cat "$USER_DUMP"
} > "$FALLBACK_DUMP" || exit 1
if ! "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$FALLBACK_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$FALLBACK_OUTPUT" \
        >"$TEST_TMP/decoy-fallback.out" 2>&1; then
        cat "$TEST_TMP/decoy-fallback.out" >&2
        echo "FAIL: parser did not continue after a failed ARC4 candidate" >&2
        exit 1
fi
if ! grep -Fq "I'm a super critical and private script !" "$FALLBACK_OUTPUT"; then
        echo "FAIL: fallback ARC4 candidate recovered incorrect source" >&2
        exit 1
fi

# An operand containing the call target is not itself a call instruction.
CALLADDR_OPERAND_DUMP="$TEST_TMP/call-address-as-operand.txt"
CALLADDR_OPERAND_OUTPUT="$TEST_TMP/no output for call-address operands.sh"
sed -E "/call.*${ARC4_OFFSET}/i\\  000000: mov edi,0x${ARC4_OFFSET}" "$USER_DUMP" > "$CALLADDR_OPERAND_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$CALLADDR_OPERAND_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$CALLADDR_OPERAND_OUTPUT" \
        >"$TEST_TMP/call-address-operands.out" 2>&1; then
        echo "FAIL: operand values matching the ARC4 target were silently discarded" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 argument addresses: more than 14 candidates.' "$TEST_TMP/call-address-operands.out"; then
        echo "FAIL: ARC4 target-valued operands were not counted as address candidates" >&2
        cat "$TEST_TMP/call-address-operands.out" >&2
        exit 1
fi
if [ -e "$CALLADDR_OPERAND_OUTPUT" ]; then
        echo "FAIL: ambiguous call-target operands left an output file" >&2
        exit 1
fi

# Extra address operands in a call's context must be rejected as ambiguous.
AMBIGUOUS_ADDR_DUMP="$TEST_TMP/ambiguous ARC4 addresses.txt"
AMBIGUOUS_ADDR_OUTPUT="$TEST_TMP/no output for ambiguous addresses.sh"
sed -E "/call.*${ARC4_OFFSET}/i\\  000000: mov edi,0xdead00" "$USER_DUMP" > "$AMBIGUOUS_ADDR_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$AMBIGUOUS_ADDR_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$AMBIGUOUS_ADDR_OUTPUT" \
        >"$TEST_TMP/ambiguous-addresses.out" 2>&1; then
        echo "FAIL: ambiguous ARC4 argument addresses were accepted" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 argument addresses: more than 14 candidates.' "$TEST_TMP/ambiguous-addresses.out"; then
        echo "FAIL: ambiguous ARC4 addresses did not trigger the expected guard" >&2
        cat "$TEST_TMP/ambiguous-addresses.out" >&2
        exit 1
fi
if [ -e "$AMBIGUOUS_ADDR_OUTPUT" ]; then
        echo "FAIL: ambiguous ARC4 addresses left an output file" >&2
        exit 1
fi

# Extra size immediates must be rejected independently of address extraction.
AMBIGUOUS_SIZE_DUMP="$TEST_TMP/ambiguous ARC4 sizes.txt"
AMBIGUOUS_SIZE_OUTPUT="$TEST_TMP/no output for ambiguous sizes.sh"
sed -E "/call.*${ARC4_OFFSET}/i\\  000000: mov DWORD PTR [rsp+0x4],0x20" "$USER_DUMP" > "$AMBIGUOUS_SIZE_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$AMBIGUOUS_SIZE_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$AMBIGUOUS_SIZE_OUTPUT" \
        >"$TEST_TMP/ambiguous-sizes.out" 2>&1; then
        echo "FAIL: ambiguous ARC4 argument sizes were accepted" >&2
        exit 1
fi
if ! grep -Fq 'Ambiguous ARC4 argument sizes: more than 14 candidates.' "$TEST_TMP/ambiguous-sizes.out"; then
        echo "FAIL: ambiguous ARC4 sizes did not trigger the expected guard" >&2
        cat "$TEST_TMP/ambiguous-sizes.out" >&2
        exit 1
fi
if [ -e "$AMBIGUOUS_SIZE_OUTPUT" ]; then
        echo "FAIL: ambiguous ARC4 sizes left an output file" >&2
        exit 1
fi

# Malformed string data must be rejected before any output is installed.
BAD_STRINGS="$TEST_TMP/malformed strings.txt"
BAD_OUTPUT="$TEST_TMP/should not exist.sh"
printf 'not an objdump string dump\n' > "$BAD_STRINGS" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --dumpfile "$USER_DUMP" --stringfile "$BAD_STRINGS" \
        --outputfile "$BAD_OUTPUT" >"$TEST_TMP/malformed.out" 2>&1; then
        echo "FAIL: malformed string dump was accepted" >&2
        exit 1
fi
if [ -e "$BAD_OUTPUT" ]; then
        echo "FAIL: malformed input left a partial output file" >&2
        exit 1
fi
if ! grep -Fq 'Extracted ARC4 argument data is incomplete or malformed.' "$TEST_TMP/malformed.out"; then
        echo "FAIL: malformed dump did not reach the expected parser validation" >&2
        cat "$TEST_TMP/malformed.out" >&2
        exit 1
fi

# Malformed disassembly must fail cleanly before creating an output file.
BAD_DUMP="$TEST_TMP/malformed disassembly.txt"
BAD_DUMP_OUTPUT="$TEST_TMP/no output from malformed disassembly.sh"
printf 'not an objdump disassembly\n' > "$BAD_DUMP" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --arc4 000000 --dumpfile "$BAD_DUMP" \
        --stringfile "$USER_STRINGS" --outputfile "$BAD_DUMP_OUTPUT" \
        >"$TEST_TMP/bad-disassembly.out" 2>&1; then
        echo "FAIL: malformed disassembly was accepted" >&2
        exit 1
fi
if [ -e "$BAD_DUMP_OUTPUT" ]; then
        echo "FAIL: malformed disassembly left an output file" >&2
        exit 1
fi
if ! grep -Fq 'Unable to extract addresses of 14 arc4 args' "$TEST_TMP/bad-disassembly.out"; then
        echo "FAIL: malformed disassembly did not reach the expected validation" >&2
        cat "$TEST_TMP/bad-disassembly.out" >&2
        exit 1
fi

# Existing output must be rejected without changing its contents.
EXISTING_OUTPUT="$TEST_TMP/do not overwrite.sh"
printf 'keep this exact content\n' > "$EXISTING_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$EXISTING_OUTPUT" >"$TEST_TMP/overwrite.out" 2>&1; then
        echo "FAIL: existing output file was overwritten" >&2
        exit 1
fi
if [ "$(cat "$EXISTING_OUTPUT")" != "keep this exact content" ]; then
        echo "FAIL: existing output file contents changed" >&2
        exit 1
fi

# Existing symlinks, including dangling symlinks, must never be replaced.
SYMLINK_TARGET="$TEST_TMP/symlink target.txt"
SYMLINK_OUTPUT="$TEST_TMP/symlink output.sh"
printf 'preserve symlink target\n' > "$SYMLINK_TARGET" || exit 1
ln -s -- "$SYMLINK_TARGET" "$SYMLINK_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$SYMLINK_OUTPUT" \
        >"$TEST_TMP/symlink-overwrite.out" 2>&1; then
        echo "FAIL: existing output symlink was replaced" >&2
        exit 1
fi
if [ ! -L "$SYMLINK_OUTPUT" ] ||
        [ "$(cat "$SYMLINK_TARGET")" != "preserve symlink target" ]; then
        echo "FAIL: output symlink or its target was modified" >&2
        exit 1
fi

DANGLING_SYMLINK_OUTPUT="$TEST_TMP/dangling output.sh"
DANGLING_SYMLINK_TARGET="$TEST_TMP/missing symlink target"
ln -s -- "$DANGLING_SYMLINK_TARGET" "$DANGLING_SYMLINK_OUTPUT" || exit 1
if "$SCRIPT" "$FIXTURE_COPY" --outputfile "$DANGLING_SYMLINK_OUTPUT" \
        >"$TEST_TMP/dangling-symlink-overwrite.out" 2>&1; then
        echo "FAIL: dangling output symlink was replaced" >&2
        exit 1
fi
if [ ! -L "$DANGLING_SYMLINK_OUTPUT" ] || [ -e "$DANGLING_SYMLINK_TARGET" ]; then
        echo "FAIL: dangling output symlink was modified or target created" >&2
        exit 1
fi

echo "PASS: CLI smoke tests"
