#!/bin/bash
# GNU getopt and text utilities must not inherit compatibility modes that
# change option parsing or make "--" behave as an input filename.
unset GETOPT_COMPATIBLE POSIXLY_CORRECT

###################
# Author: Luiz Otavio Duarte a.k.a. (LOD)
#  11/03/08 - v0.1
# Updated: Yann CAM v0.2 - yann.cam@gmail.com | www.asafety.fr
#  06/27/13 - v0.2
#  -- Adding new objdump format (2.22) to retrieve data (especially on Ubuntu distribution)
#  -- Patch few regex with sorted address list
# Updated: Yann CAM v0.3 - yann.cam@gmail.com | www.asafety.fr
#  18/11/15 - v0.3
#  -- Adapt script for new architecture
#  -- Clean and optimize functions
#  -- Add an (unsigned long) cast in shc C source code
# Updated: Yann CAM v0.4 - yann.cam@gmail.com | www.asafety.fr
#  14/12/15 - v0.4
#  -- Comment specific return statement in C source
# Updated: Yann CAM v0.5 - yann.cam@gmail.com | www.asafety.fr
#  15/12/15 - v0.5
#  -- Patch extract arc4 function to keep the latest offset only
# Updated: Yann CAM v0.6 - yann.cam@gmail.com | www.asafety.fr
#  16/12/15 - v0.6
#  -- Add bash script options (getopts)
# Updated: Yann CAM v0.7 - yann.cam@gmail.com | www.asafety.fr
#  07/28/16 - v0.7
#  -- Add support of multiple ARC4 offsets auto-retrieved by script (iterate over each one), specialy for huge bash file encrypted
#  -- Force .sh extension to decrypted file, for initial file without extension (prevent rewrite of original file)
# Updated: Yann CAM v0.8 - yann.cam@gmail.com | www.asafety.fr
#  01/23/17 - v0.8
#  -- Adjust grep for retrieve PWD_SIZE in OBJDUMP to ignore movb instruction (https://github.com/yanncam/UnSHc/issues/12)
# Development baseline: Marcelo Trindade 0.9.0-dev - marcelost@riseup.net | www.devnux.com.br
#  12/01/26 - v0.9.0-dev
#  -- Modernized version with improved parsing, input validation,
#     error handling, and safe output management.
#  -- Original v0.8 source preserved in release/0.8/.
###################
# Tested on :
#  Ubuntu 14.04.3 LTS x86_64
#    Linux server 3.13.0-61-generic #100-Ubuntu SMP Wed Jul 29 11:21:34 UTC 2015 x86_64 x86_64 x86_64 GNU/Linux
#    Linux version 3.13.0-61-generic (buildd@lgw01-50) (gcc version 4.8.2 (Ubuntu 4.8.2-19ubuntu1) ) #100-Ubuntu SMP Wed Jul 29 11:21:34 UTC 2015
#
#  CentOS release 6.6 (Final) x86_64
#    Linux server 2.6.32-504.23.4.el6.x86_64 #1 SMP Tue Jun 9 20:57:37 UTC 2015 x86_64 x86_64 x86_64 GNU/Linux
#    Linux version 2.6.32-504.23.4.el6.x86_64 (mockbuild@c6b9.bsys.dev.centos.org) (gcc version 4.4.7 20120313 (Red Hat 4.4.7-11) (GCC) ) #1 SMP Tue Jun 9 20:57:37 UTC 2015
#
#  Debian 7.8 i686
#    Linux server 3.2.0-4-686-pae #1 SMP Debian 3.2.68-1+deb7u2 i686 GNU/Linux
#    Linux version 3.2.0-4-686-pae (debian-kernel@lists.debian.org) (gcc version 4.6.3 (Debian 4.6.3-14) ) #1 SMP Debian 3.2.68-1+deb7u2
###################
VERSION="0.9.0-dev"

OBJDUMP=$(command -v objdump 2>/dev/null)
GREP=$(command -v grep 2>/dev/null)
CUT=$(command -v cut 2>/dev/null)
RM=$(command -v rm 2>/dev/null)
UNIQ=$(command -v uniq 2>/dev/null)
SORT=$(command -v sort 2>/dev/null)
GCC=$(command -v gcc 2>/dev/null)
WC=$(command -v wc 2>/dev/null)
AWK=$(command -v awk 2>/dev/null)
SED=$(command -v sed 2>/dev/null)
TR=$(command -v tr 2>/dev/null)
HEAD=$(command -v head 2>/dev/null)
TAIL=$(command -v tail 2>/dev/null)

BINARY=""
for bootstrap_command in mktemp rm getopt; do
        if ! command -v "$bootstrap_command" >/dev/null 2>&1; then
                echo "[-] Error, required command not found: $bootstrap_command" >&2
                exit 1
        fi
done
TEMP_WORKDIR=$(mktemp -d -- "${TMPDIR:-/tmp}/unshc.XXXXXX") || {
        echo "[-] Error, cannot create private temporary directory" >&2
        exit 1
}
WORKDIR=$(cd -- "$TEMP_WORKDIR" && pwd -P) || {
        "$RM" -rf -- "$TEMP_WORKDIR"
        echo "[-] Error, cannot resolve private temporary directory" >&2
        exit 1
}
TMPBINARY="$WORKDIR/unshc"
DUMPFILE=""
STRINGFILE=""
CALLFILE="$WORKDIR/calls.txt"
CALLADDRFILE="$WORKDIR/call-addresses.txt"
CALLSIZEFILE="$WORKDIR/call-sizes.txt"
: > "$CALLFILE"
: > "$CALLADDRFILE"
: > "$CALLSIZEFILE"

# Remove only files created inside this private directory. User-supplied files
# are never passed to cleanup.
function clean(){
        if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
                "$RM" -rf -- "$WORKDIR"
        fi
}
trap clean EXIT
trap 'exit 1' HUP INT TERM


# Variable to know the index of variables.
# This var is to loop on each 14 arc4() call with ordered args.
j=0

# Simple usage help / man
function usage(){
        printf '[*] Usage : %s [OPTIONS] <file.sh.x>\n' "$0"
        printf "\t -h | --help                          : print this help message\n"
        printf "\t -a OFFSET | --arc4 OFFSET            : specify the arc4() offset arbitrarily (without 0x prefix)\n"
        printf "\t -d DUMPFILE | --dumpfile DUMPFILE    : provide an object dump file (objdump -D script.sh.x > DUMPFILE)\n"
        printf "\t -s STRFILE | --stringfile STRFILE    : provide a string dump file (objdump -s script.sh.x > STRFILE)\n"
        printf "\t -o OUTFILE | --outputfile OUTFILE    : indicate the output file name\n\n"
        printf "[*] e.g : \n"
        printf '\t%s script.sh.x\n' "$0"
        printf '\t%s script.sh.x -o script_decrypted.sh\n' "$0"
        printf '\t%s script.sh.x -a 400f9b\n' "$0"
        printf '\t%s script.sh.x -d /tmp/dumpfile -s /tmp/strfile\n' "$0"
        printf '\t%s script.sh.x -a 400f9b -d /tmp/dumpfile -s /tmp/strfile -o script_decrypted.sh\n' "$0"
}

# Clean error exit function. EXIT trap performs private-temp cleanup.
function exit_error(){
        exit 1
}

# Check every external command used by the script before processing input.
function check_binaries() {
        local command_name
        for command_name in objdump grep cut rm uniq sort gcc wc awk sed tr head tail mktemp chmod getopt mv; do
                if ! command -v "$command_name" >/dev/null 2>&1; then
                        echo "[-] Error, required command not found: $command_name" >&2
                        exit_error
                fi
        done
}

# Create dump files of encrypted script
function generate_dump() {
        # DUMPFILE dump to retrive arc4 address, address and size of each arc4 arguments and pwd
        if [ "$DUMPFILE" = "$WORKDIR/objdump.txt" ]; then
                "$OBJDUMP" -D -- "$BINARY" > "$DUMPFILE" || {
                        echo "[-] Error generating object dump" >&2
                        exit_error
                }
        fi
        # STRINGFILE dump to retrieve pwd and arc4 argument
        if [ "$STRINGFILE" = "$WORKDIR/strings.txt" ]; then
                "$OBJDUMP" -s -- "$BINARY" > "$STRINGFILE" || {
                        echo "[-] Error generating string dump" >&2
                        exit_error
                }
        fi
}

# Find out the most called function. This function is arc4() and there are 14 calls.
# Update 27/06/2013 : Regexps updated to match new objdump format and retrieve the $CALLADDR from his number of call (bug initial with "sort")
# Update 16/11/2015 : Adding new architecture support
# Update 28/07/2016 : Adding multiple ARC4 offsets support (loop on each candidate)
function extract_arc4_call_addr(){
	TAILNUMBER=$1
	# Extract only the direct call target. Symbol annotations may contain other hex values.
	# shellcheck disable=SC2016
	CALLADDRS=$("$GREP" -iEo "(^|[[:space:]])call[q]?[[:space:]]+\\*?(0[xX])?[[:xdigit:]]{6,}" -- "$DUMPFILE" | "$GREP" -Eo "[[:xdigit:]]{6,}" | tr "[:upper:]" "[:lower:]" | "$SORT" | "$UNIQ" -c | "$AWK" '$1 == 14 { print $2 }' | LC_ALL=C "$SORT")
	TAILMAX=$(wc -l <<< "$CALLADDRS")
        CALLADDR=$(printf '%s\n' "$CALLADDRS" | "$TAIL" -n "$TAILNUMBER" | "$HEAD" -n 1)
        if [[ -z "$CALLADDR" || $TAILNUMBER -gt $TAILMAX ]]; then
           echo "[-] Unable to define arc4() call address..."
           exit_error
        fi
        echo "[+] ARC4 address call candidate : [0x$CALLADDR]"
}

# Extract each args values of arc4 calls
function extract_variables_from_binary(){
        # A failed candidate may have populated some variables before returning.
        # Every new candidate must restart the ordered 14-argument mapping.
        j=0
        echo "[*] Extracting each args address and size for the 14 arc4() calls with address [0x$CALLADDR]..."
        : > "$CALLADDRFILE"
        : > "$CALLSIZEFILE"
        # Initialize the number of line before CALLADDR to looking for addresses of args
        i=2
        # Match the complete call target, not a longer address sharing its prefix.
        CALL_PATTERN="(^|[[:space:]])call[q]?[[:space:]]+\\*?(0[xX])?${CALLADDR}([^[:xdigit:]]|$)"
        # Retrieve ordered list of address var and put it to "$CALLADDRFILE"
        while [[ $($WC -l < "$CALLADDRFILE") -lt 14 ]]; do
                "$GREP" -iB "$i" -E "$CALL_PATTERN" -- "$DUMPFILE" | "$GREP" -ivE "$CALL_PATTERN" | "$GREP" -Eio "(0x[[:xdigit:]]{6,})" | tr "[:upper:]" "[:lower:]" > "$CALLADDRFILE"
                if [[ $($WC -l < "$CALLADDRFILE") -gt 14 ]]; then
                        echo "[-] Ambiguous ARC4 argument addresses: more than 14 candidates." >&2
                        return 1
                fi
                i=$((i + 1))
                if [ $i -eq 10 ]; then
                        echo "[-] Unable to extract addresses of 14 arc4 args with ARC4 address call [0x$CALLADDR]..."
                        return 1
                fi
        done

        # Initialize the number of line before CALLADDR to looking for sizes of args
        i=3
        # Retrieve ordered list of size var and append it to "$CALLSIZEFILE"
        while [[ $($WC -l < "$CALLSIZEFILE") -lt 14 ]]; do
                # AT&T syntax places immediates before a comma; Intel syntax
                # commonly places them at the end of the instruction line.
                "$GREP" -iB "$i" -E "$CALL_PATTERN" -- "$DUMPFILE" | "$GREP" -ivE "$CALL_PATTERN" | "$GREP" -Eio "0[xX][[:xdigit:]]+([,]|$)" | "$GREP" -Eio "0[xX][[:xdigit:]]+" | "$GREP" -Eiv "0[xX][[:xdigit:]]{6,}" | tr "[:upper:]" "[:lower:]" > "$CALLSIZEFILE"
                if [[ $($WC -l < "$CALLSIZEFILE") -gt 14 ]]; then
                        echo "[-] Ambiguous ARC4 argument sizes: more than 14 candidates." >&2
                        return 1
                fi
                i=$((i + 1))
                if [ $i -eq 10 ]; then
                        echo "[-] Unable to extract sizes of 14 arc4 args with ARC4 address call [0x$CALLADDR]..."
                        return 1
                fi
        done

        # For each full address in the two extracted lists.
        mapfile -t LISTOFADDR < "$CALLADDRFILE"
        mapfile -t LISTOFSIZE < "$CALLSIZEFILE"
        if [ "${#LISTOFADDR[@]}" -ne 14 ] || [ "${#LISTOFSIZE[@]}" -ne 14 ]; then
                echo "[-] Incomplete ARC4 argument extraction (addresses: ${#LISTOFADDR[@]}, sizes: ${#LISTOFSIZE[@]})." >&2
                return 1
        fi
        for (( x = 0; x < ${#LISTOFADDR[*]}; x = x+1 ))
        do
                i=${LISTOFADDR[$x],,}
                NBYTES=${LISTOFSIZE[$x],,}
                if [[ ! "$i" =~ ^0x[[:xdigit:]]{6,}$ || ! "$NBYTES" =~ ^0x[[:xdigit:]]+$ ]]; then
                        echo "[-] Invalid address or size in ARC4 argument list." >&2
                        return 1
                fi
                # Bound the hexadecimal representation before Bash arithmetic.
                # This prevents oversized values from wrapping around intmax_t.
                if [ "${#NBYTES}" -gt 18 ]; then
                        echo "[-] ARC4 argument size representation is too large." >&2
                        return 1
                fi
                NBYTES_VALUE=$((NBYTES))
                if [ "$NBYTES_VALUE" -lt 1 ] || [ "$NBYTES_VALUE" -gt 1048576 ]; then
                        echo "[-] ARC4 argument size is outside the supported range." >&2
                        return 1
                fi
        echo -e "\t[$x] Working with var address at offset [$i] ($NBYTES bytes)"
        # Some diferences in assembly.
        # We can have:
        #  mov <adr>,%eax
        #  push 0x<hex>
        #  push %eax
        #  call $CALLADDR
        #
        #  or
        #
        #  push 0x<hex>
        #  push 0x<adr>
        #  call $CALLADDR
        #
        # UPDATE 27/06/2013 :
        # Adding support of objdump format
        # New format supported (Debian 7 x86) :
        #
        #  movl   $0x<hex>,0x4(%esp)
        #
        #  movl   $0x<adr>,(%esp)
        #  call   $CALLADDR
        #
        # UPDATE 18/11/2015 :
        # Adding support of objdump format
        # Ubuntu 14.04 LTS x86_64
        #
        #  mov    $0x<hex>,%esi
        #  mov    $0x<adr>,%edi
        #  callq  $CALLADDR <fork@plt+0x23b>
        #

        # Key is the address with the variable content.
        KEY=$(printf '%s\n' "$i" | "$CUT" -d 'x' -f 2)

        # A 2 bytes variable (NBYTES > 0) can be found like this: (in STRINGFILE)
        # ---------------X
        # X---------------
        #
        # So we need 2 lines from STRINGFILE to make it all correct. So:
        NLINES=$((NBYTES / 16 + 2))

        # All line in STRINGFILE starts from 0 to f. So LASTBIT tells me the index in the line to start recording.
        LASTBYTE=$((16#${KEY: -1}))

        # Grep all lines needed from STRINGFILE, merge lines.
        # shellcheck disable=SC2016
        STRING=$( $GREP -A $((NLINES - 1)) -E "^ ${KEY:0:$((${#KEY}-1))}0 " -- "$STRINGFILE" | $AWK '{ print $2$3$4$5}' | $TR '\n' 'T' | $SED -e "s:T::g")

        # Change string to begin in the line index.
	STRING=${STRING:$((2 * LASTBYTE))}
        # Cut the string to the number off bytes of the variable.
        STRING=${STRING:0:$((NBYTES_VALUE * 2))}
        if [[ ! "$STRING" =~ ^[[:xdigit:]]+$ ]] || [ "${#STRING}" -ne "$((NBYTES_VALUE * 2))" ]; then
                echo "[-] Extracted ARC4 argument data is incomplete or malformed." >&2
                return 1
        fi

        # We need to convert to a \x??\x?? structure so:
        # We need to convert to a \x??\x?? structure so:
        FINALSTRING=""
        for ((i = 0; i < $((${#STRING} /2 )); i++)); do
                        FINALSTRING="${FINALSTRING}\x${STRING:$((i * 2)):2}"
        done

        define_variable
   done
   return 0
}

# arc4 function is called 14 times in the C code.
# Each call is done with the same args sequence even if their declaration is randomized :
# msg1, date, shll, inlo, xecc, lsto, tst1, chk1, msg2, rlax, opts, text, tst2 and chk2.
function define_variable() {
   case "$j" in
   0)   VAR_MSG1=$FINALSTRING
                VAR_MSG1_Z=$NBYTES;;
   1)   VAR_DATE=$FINALSTRING
                VAR_DATE_Z=$NBYTES;;
   2)   VAR_SHLL=$FINALSTRING
                VAR_SHLL_Z=$NBYTES;;
   3)   VAR_INLO=$FINALSTRING
                VAR_INLO_Z=$NBYTES;;
   4)   VAR_XECC=$FINALSTRING
                VAR_XECC_Z=$NBYTES;;
   5)   VAR_LSTO=$FINALSTRING
                VAR_LSTO_Z=$NBYTES;;
   6)   VAR_TST1=$FINALSTRING
                VAR_TST1_Z=$NBYTES;;
   7)   VAR_CHK1=$FINALSTRING
                VAR_CHK1_Z=$NBYTES;;
   8)   VAR_MSG2=$FINALSTRING
                VAR_MSG2_Z=$NBYTES;;
   9)   VAR_RLAX=$FINALSTRING
                VAR_RLAX_Z=$NBYTES;;
   10)  VAR_OPTS=$FINALSTRING
                VAR_OPTS_Z=$NBYTES;;
   11)  VAR_TEXT=$FINALSTRING
                VAR_TEXT_Z=$NBYTES;;
   12)  VAR_TST2=$FINALSTRING
                VAR_TST2_Z=$NBYTES;;
   13)  VAR_CHK2=$FINALSTRING
                VAR_CHK2_Z=$NBYTES;;
   esac
   j=$((j + 1))
}


# The password is used in the key function right before first call to arc4.
# So we need the previous call just before the first "call ARC4_CALLADDR" and its args.
# Update 27/06/2013 : Add new objdump format
# Update 18/11/2015 : Simplify extraction
# Update 23/01/2017 : Ignore movb instruction
function extract_password_from_binary(){
        echo "[*] Extracting password..."
        KEY_ADDR=""
        KEY_SIZE=""

        # Initialize the number of line before CALLADDR to watch
        i=5
        while [[ ( -z "$KEY_ADDR" ) || ( -z "$KEY_SIZE" ) ]]; do
                "$GREP" -iB "$i" -m 1 -E "$CALL_PATTERN" -- "$DUMPFILE" | "$GREP" -ivE "$CALL_PATTERN" > "$CALLFILE"
                #cat $CALLFILE
                # Adjust these two next line to grep right addr & size value (depending on your architecture)
                KEY_ADDR=$("$GREP" -iB 3 -m 1 -E '(^|[[:space:]])call[q]?[[:space:]]' "$CALLFILE" | "$GREP" -i mov | "$GREP" -oEi "0[xX][[:xdigit:]]{6,}" | "$HEAD" -n 1)
                KEY_SIZE=$("$GREP" -iB 3 -m 1 -E '(^|[[:space:]])call[q]?[[:space:]]' "$CALLFILE" | "$GREP" -i mov | "$GREP" -iv "$KEY_ADDR" | "$GREP" -iv movb | "$GREP" -oEi "0[xX][[:xdigit:]]+" | "$HEAD" -n 1)
                i=$((i + 1))
                if [ $i -eq 10 ]; then
                        echo "[-] Error, function call previous first call of arc4() hasn't been identified..."
                        exit_error
                fi
        done
        # Normalize hexadecimal operands before matching offsets in the objdump string dump.
        KEY_ADDR=${KEY_ADDR,,}
        KEY_SIZE=${KEY_SIZE,,}
        echo -e "\t[+] PWD size found : [$KEY_SIZE]"
        if [[ ! "$KEY_ADDR" =~ ^0x[[:xdigit:]]{6,}$ || ! "$KEY_SIZE" =~ ^0x[[:xdigit:]]+$ ]]; then
                echo "[-] Extracted password address or size is invalid." >&2
                exit_error
        fi
        # Bound the hexadecimal representation before Bash arithmetic.
        if [ "${#KEY_SIZE}" -gt 18 ]; then
                echo "[-] Extracted password size representation is too large." >&2
                exit_error
        fi
        KEY_SIZE_VALUE=$((KEY_SIZE))
        if [ "$KEY_SIZE_VALUE" -lt 1 ] || [ "$KEY_SIZE_VALUE" -gt 1048576 ]; then
                echo "[-] Extracted password size is outside the supported range." >&2
                exit_error
        fi

        KEY=$(echo "$KEY_ADDR" | "$CUT" -d "x" -f 2)
        # Like the other NLINES
        NLINES=$((KEY_SIZE / 16 + 2))
        # Like the other LASTBYTE
        LASTBYTE="0x${KEY:$((${#KEY}-1))}"
        # Extract PWD from STRINGFILE
        # shellcheck disable=SC2016
        STRING=$( $GREP -A $((NLINES - 1)) -E "^ ${KEY:0:$((${#KEY}-1))}0 " -- "$STRINGFILE" | $AWK '{ print $2$3$4$5}' | $TR '\n' 'T' | $SED -e "s:T::g")
        STRING=${STRING:$((2 * LASTBYTE))}
        STRING=${STRING:0:$((KEY_SIZE_VALUE * 2))}
        if [[ ! "$STRING" =~ ^[[:xdigit:]]+$ ]] || [ "${#STRING}" -ne "$((KEY_SIZE_VALUE * 2))" ]; then
                echo "[-] Extracted password data is incomplete or malformed." >&2
                exit_error
        fi
        # Encode / rewrite PWD in the \x??\x?? format
        FINALSTRING=""
        for ((i=0;i<$((${#STRING} /2 ));i++)); do
                FINALSTRING="${FINALSTRING}\x${STRING:$((i * 2)):2}"
        done
        VAR_PSWD=$FINALSTRING
}

# This function append a generic engine for decrypt from shc project. With out own new variables extracted.
# Rather than execute the source code decrypted, it's printed in stdout.
function generic_file(){
cat > "${TMPBINARY}.c" << EOF
#define msg1_z $VAR_MSG1_Z
#define date_z $VAR_DATE_Z
#define shll_z $VAR_SHLL_Z
#define inlo_z $VAR_INLO_Z
#define xecc_z $VAR_XECC_Z
#define lsto_z $VAR_LSTO_Z
#define tst1_z $VAR_TST1_Z
#define chk1_z $VAR_CHK1_Z
#define msg2_z $VAR_MSG2_Z
#define rlax_z $VAR_RLAX_Z
#define opts_z $VAR_OPTS_Z
#define text_z $VAR_TEXT_Z
#define tst2_z $VAR_TST2_Z
#define chk2_z $VAR_CHK2_Z
#define pswd_z $KEY_SIZE

static char msg1 [] = "$VAR_MSG1";
static char date [] = "$VAR_DATE";
static char shll [] = "$VAR_SHLL";
static char inlo [] = "$VAR_INLO";
static char xecc [] = "$VAR_XECC";
static char lsto [] = "$VAR_LSTO";
static char tst1 [] = "$VAR_TST1";
static char chk1 [] = "$VAR_CHK1";
static char msg2 [] = "$VAR_MSG2";
static char rlax [] = "$VAR_RLAX";
static char opts [] = "$VAR_OPTS";
static char text [] = "$VAR_TEXT";
static char tst2 [] = "$VAR_TST2";
static char chk2 [] = "$VAR_CHK2";
static char pswd [] = "$VAR_PSWD";


/* rtc.c */

#include <sys/stat.h>
#include <sys/types.h>

#include <stdio.h>
#include <string.h>

/* 'Alleged RC4' */

static unsigned char stte[256], indx, jndx, kndx;

/*
 * Reset arc4 stte.
 */
void stte_0(void)
{
        indx = jndx = kndx = 0;
        do {
                stte[indx] = indx;
        } while (++indx);
}

/*
 * Set key. Can be used more than once.
 */
void key(void * str, int len)
{
        unsigned char tmp, * ptr = (unsigned char *)str;
        while (len > 0) {
                do {
                        tmp = stte[indx];
                        kndx += tmp;
                        kndx += ptr[(int)indx % len];
                        stte[indx] = stte[kndx];
                        stte[kndx] = tmp;
                } while (++indx);
                if (len <= 256)
                        break;
                ptr += 256;
                len -= 256;
        }
}

/*
 * Crypt data.
 */
void arc4(void * str, int len)
{
        unsigned char tmp, * ptr = (unsigned char *)str;
        while (len > 0) {
                indx++;
                tmp = stte[indx];
                jndx += tmp;
                stte[indx] = stte[jndx];
                stte[jndx] = tmp;
                tmp += stte[indx];
                *ptr ^= stte[tmp];
                ptr++;
                len--;
        }
}

/* End of ARC4 */

/*
 * Key with file invariants.
 */
int key_with_file(char * file)
{
        struct stat statf[1];
        struct stat control[1];

        if (stat(file, statf) < 0)
                return -1;

        /* Turn on stable fields */
        memset(control, 0, sizeof(control));
        control->st_ino = statf->st_ino;
        control->st_dev = statf->st_dev;
        control->st_rdev = statf->st_rdev;
        control->st_uid = statf->st_uid;
        control->st_gid = statf->st_gid;
        control->st_size = statf->st_size;
        control->st_mtime = statf->st_mtime;
        control->st_ctime = statf->st_ctime;
        key(control, sizeof(control));
        return 0;
}



int xsh(void)
{
        stte_0();
        key(pswd, pswd_z);
        arc4(msg1, msg1_z);
        arc4(date, date_z);
        //if (date[0] && date[0]<time(NULL))
        //        return msg1;
        arc4(shll, shll_z);
        arc4(inlo, inlo_z);
        arc4(xecc, xecc_z);
        arc4(lsto, lsto_z);
        arc4(tst1, tst1_z);
        key(tst1, tst1_z);
        arc4(chk1, chk1_z);
        if ((chk1_z != tst1_z) || memcmp(tst1, chk1, tst1_z)) {
                fprintf(stderr, "Decryption integrity check failed.\\n");
                return 1;
        }

        arc4(msg2, msg2_z);
        arc4(rlax, rlax_z);
        if (!rlax[0] && key_with_file(shll)) {
                fprintf(stderr, "Required file invariant check failed.\\n");
                return 1;
        }
        arc4(opts, opts_z);
        arc4(text, text_z);
        arc4(tst2, tst2_z);
        key(tst2, tst2_z);
        arc4(chk2, chk2_z);
        if ((chk2_z != tst2_z) || memcmp(tst2, chk2, tst2_z)) {
                fprintf(stderr, "Decrypted source integrity check failed.\\n");
                return 1;
        }
        if (text_z < 1 || text[text_z - 1] != '\\0') {
                fprintf(stderr, "Decrypted source is missing its NUL terminator.\\n");
                return 1;
        }
        if (fwrite(text, 1, (size_t)(text_z - 1), stdout) != (size_t)(text_z - 1) ||
                ferror(stdout)) {
                fprintf(stderr, "Unable to write recovered source.\\n");
                return 1;
        }
        return 0;
}

int main(void)
{
        return xsh();
}
EOF
}

##########################################
## Starting
echo " _   _       _____ _   _      "
echo "| | | |     /  ___| | | |     "
echo "| | | |_ __ \ \`--.| |_| | ___ "
echo "| | | | '_ \ \`--. \  _  |/ __|"
echo "| |_| | | | /\__/ / | | | (__ "
echo " \___/|_| |_\____/\_| |_/\___|"
echo
echo "--- UnSHc - The shc decrypter."
echo "--- Version: $VERSION"
echo "------------------------------"
echo "UnSHc is used to decrypt script encrypted with SHc"
echo "Original idea from Luiz Octavio Duarte (LOD)"
echo "Updated and modernized by Yann CAM"
echo "- SHc   : [http://www.datsi.fi.upm.es/~frosal/]"
echo "- UnSHc : [https://www.asafety.fr/unshc-the-shc-decrypter/]"
echo "------------------------------"
echo

if [ $# -lt 1 ]; then
        echo "[?] Type -h or --help for how to use it"
        clean
        exit 0
fi

OPTS=$(getopt -o "ha:d:s:o:" -l help,arc4:,dumpfile:,stringfile:,outputfile: -- "$@") || exit_error
eval set -- "$OPTS"

while [ "$#" -gt 0 ] ; do
        case "$1" in
                -h|--help)
                        usage;
                        clean;
                        exit 0;;
                -a|--arc4)
                        if [ -z "$2" ]; then
                                echo "[-] Empty value for option: [$1]" >&2
                                exit_error
                        fi
                        echo "[+] ARC4() offset function call address specified [0x$2]";
                        CALLADDR=$2;
                        shift 2;;
                -d|--dumpfile)
                        if [ -z "$2" ]; then
                                echo "[-] Empty value for option: [$1]" >&2
                                exit_error
                        fi
                        echo "[+] Object dump file specified [$2]";
                        DUMPFILE=$2;
                        shift 2;;
                -s|--stringfile)
                        if [ -z "$2" ]; then
                                echo "[-] Empty value for option: [$1]" >&2
                                exit_error
                        fi
                        echo "[+] String dump file specified [$2]";
                        STRINGFILE=$2;
                        shift 2;;
                -o|--outputfile)
                        if [ -z "$2" ]; then
                                echo "[-] Empty value for option: [$1]" >&2
                                exit_error
                        fi
                        echo "[+] Output file name specified [$2]";
                        OUTPUTFILE=$2;
                        shift 2;;
                --)
                        shift
                        if [ -n "$BINARY" ] && [ "$#" -gt 0 ]; then
                                echo "[-] Unexpected extra argument: [$1]" >&2
                                exit_error
                        fi
                        if [ "$#" -gt 1 ]; then
                                echo "[-] Unexpected extra argument: [$2]" >&2
                                exit_error
                        fi
                        if [ "$#" -eq 1 ]; then
                                BINARY=$1
                                echo "[*] Input file name to decrypt [$BINARY]"
                                shift
                        fi
                        break;;
                -*)
                        echo "[-] Unknown option: [$1]" >&2;
                        exit_error;;
                *)
                        if [ -n "$BINARY" ]; then
                                echo "[-] Unexpected extra argument: [$1]" >&2
                                exit_error
                        fi
                        echo "[*] Input file name to decrypt [$1]";
                        BINARY=$1
                        shift 1;;
        esac
done

# The help and argument parser paths should work without the processing toolchain.
check_binaries

if [ -n "$CALLADDR" ] && { [[ ! "$CALLADDR" =~ ^[[:xdigit:]]+$ ]] || [ "${#CALLADDR}" -gt 16 ]; }; then
        echo "[-] Invalid ARC4 offset. Use up to 16 hexadecimal digits without the 0x prefix." >&2
        exit_error
fi
# GNU objdump emits lowercase hexadecimal addresses; normalize user input.
if [ -n "$CALLADDR" ]; then
        CALLADDR=${CALLADDR,,}
fi

if [ -z "$BINARY" ] || [ ! -f "$BINARY" ] || [ ! -r "$BINARY" ]; then
        echo "[-] Error, input file is missing, not regular, or unreadable: [$BINARY]" >&2
        exit_error
fi
if [ -z "$DUMPFILE" ]; then
        DUMPFILE="$WORKDIR/objdump.txt"
else
        if [ ! -f "$DUMPFILE" ] || [ ! -r "$DUMPFILE" ]; then
                echo "[-] Object dump file is missing or unreadable: [$DUMPFILE]" >&2
                exit_error
        fi
fi
if [ -z "$STRINGFILE" ]; then
        STRINGFILE="$WORKDIR/strings.txt"
else
        if [ ! -f "$STRINGFILE" ] || [ ! -r "$STRINGFILE" ]; then
                echo "[-] String dump file is missing or unreadable: [$STRINGFILE]" >&2
                exit_error
        fi
fi

# Fill DUMPFILE and STRINGFILE from objdump of the *.sh.x encrypted script
generate_dump

# Find out the most called function. This function is arc4() and there are 14 calls.
# Then retrieve the data used in each CALLADDR call
c=1
if [ -z "$CALLADDR" ]; then
	# Try candidates until the complete extraction succeeds. A failed candidate
	# may still leave 14 temporary size entries behind.
        FOUND_ARC4=0
        while [ "$FOUND_ARC4" -ne 1 ]; do
		extract_arc4_call_addr "$c"
                if extract_variables_from_binary; then
                        FOUND_ARC4=1
                else
                        c=$((c + 1))
                fi
        done
else
	# Case when the ARC4 address is already defined and passed throught args
	extract_variables_from_binary || exit_error
fi

# Retrieve PWD from function call just before the first CALLADDR call
extract_password_from_binary

# Create a C source code to decrypt *.sh.x file with previously extracted data
generic_file

# Compile C source code to decrypt *.sh.x file
if ! "$GCC" -Wall -Wextra -Wformat=2 -Werror -o "$TMPBINARY" "${TMPBINARY}.c" 2>"$WORKDIR/gcc.log"; then
        echo "[-] Error compiling the temporary C source:" >&2
        "$SED" -n '1,120p' "$WORKDIR/gcc.log" >&2
        exit_error
fi
if [ -s "$WORKDIR/gcc.log" ]; then
        echo "[!] C compiler diagnostics:" >&2
        "$SED" -n '1,120p' "$WORKDIR/gcc.log" >&2
fi

echo "[*] Executing [$TMPBINARY] to decrypt [${BINARY}]"

chmod +x "$TMPBINARY" || exit_error
if [ -z "$OUTPUTFILE" ]; then
        OUTPUTFILE="${BINARY%.sh.x}.sh"
fi
if [ -e "$OUTPUTFILE" ] || [ -L "$OUTPUTFILE" ]; then
        echo "[-] Refusing to overwrite existing output file: [$OUTPUTFILE]" >&2
        exit_error
fi
TEMP_OUTPUT=$(mktemp -- "${OUTPUTFILE}.tmp.XXXXXX") || {
        echo "[-] Error creating temporary output file beside [$OUTPUTFILE]" >&2
        exit_error
}
if ! "$TMPBINARY" > "$TEMP_OUTPUT"; then
        "$RM" -f -- "$TEMP_OUTPUT"
        echo "[-] Decryption failed while writing output: [$OUTPUTFILE]" >&2
        exit_error
fi
if ! mv -n -- "$TEMP_OUTPUT" "$OUTPUTFILE" || [ -e "$TEMP_OUTPUT" ]; then
        "$RM" -f -- "$TEMP_OUTPUT"
        echo "[-] Unable to install output without overwriting an existing path: [$OUTPUTFILE]" >&2
        exit_error
fi
"$RM" -f -- "$TEMP_OUTPUT" || {
        echo "[-] Output was created, but temporary output cleanup failed." >&2
        exit_error
}

echo "[*] Retrieving initial source code in [$OUTPUTFILE]"
echo "[*] All done!"
exit 0
