# A shell workload: many small programs, pipes, child processes, signals.
set -u
export LC_ALL=C
d=$(mktemp -d) && [ -n "$d" ] && cd "$d" || exit 99
for i in $(seq 1 300); do echo "$((i * 7919 % 997)) name$((i % 17)) $((i % 5))"; done > t
sort -n t | head -3; sort -k2,2 -k1,1nr t | awk '!s[$2]++' | head -4
awk '{ n[$2] += $1; c[$2]++ } END { for (k in n) printf "%s %d %.2f\n", k, n[k], n[k] / c[k] }' t | sort | tail -3
cut -d' ' -f2 t | sort | uniq -c | sort -rn | head -2 | sed 's/^ *//'
comm -12 <(cut -d' ' -f1 t | sort -u) <(seq 100 120 | sort) | tr '\n' ' '; echo
paste -d, <(seq 3) <(seq 4 6) | sed -n '2p;$s/,/;/p'
sed -E 's/name([0-9]+)/<\1>/; 3q' t | tail -1; grep -c 'name1[0-6]' t; grep -vE '^[0-9]{3}' t | wc -l | tr -d ' '
xargs -n 2 < <(seq 5) echo pair; find . -type f -name 't*' -size +1k -exec wc -c {} + | awk '{print $1}'
mkdir -p a/b a/c; echo one > a/b/1; echo two > a/c/2; ln -s ../b/1 a/c/l 2>/dev/null; tar cf - a/b a/c/2 | tar tf - | sort
tar czf a.tgz --mtime='2026-01-01 00:00Z' --owner=0 --group=0 --sort=name --numeric-owner a/b; gzip -dc a.tgz | md5sum | cut -c1-32
split -l 100 t part.; ls part.*; cat part.* | cmp - t && echo same; printf 'a\0b\0' | tr '\0' '\n' | tac
declare -A m=([x]=1 [y]=2); m[z]=$((m[x] + m[y])); echo "${m[z]} ${#m[@]} ${!m[*]}" | tr ' ' '\n' | sort | tr '\n' ' '; echo
s="path/to/file.tar.gz"; echo "${s##*/} ${s%%.*} ${s/to/from} ${s^^} ${#s} ${s: -2}"
f() { local x=$1; (( x <= 1 )) && { echo 1; return; }; echo $(( x * $(f $((x - 1))) )); }; f 10
trap 'echo "got it"' USR1; kill -USR1 $$; trap 'echo bye' EXIT
(sleep 0.2; exit 3) & p=$!; wait $p; echo "child $?"
{ echo out; echo err >&2; } 2>&1 | sort; false | true; echo "${PIPESTATUS[@]}"
exec 3<> f3; echo hello >&3; exec 3>&-; cat f3
while read -r a b; do echo "$b-$a"; done <<< $'1 2\n3 4'
cat << E | sha256sum | cut -c1-20
$((2 ** 40)) $(echo nested $(echo deep))
E
timeout 0.3 sleep 5; echo "late $?"; printf '%05.1f|%-5s|%x|%q\n' 3.14159 ab 255 "a b"
expr 6 \* 7; test -d a -a -f t && echo yes; [[ abc =~ ^a(.)c$ ]] && echo "${BASH_REMATCH[1]}"
od -An -tx1 -N4 a.tgz | tr -d ' '; date -u -d @86400 +%F; basename /x/y.c .c; readlink -m /a/../b
yes | head -50000 | wc -l | tr -d ' '; dd if=/dev/zero bs=64k count=20 2>/dev/null | sha1sum | cut -c1-12
cd /; rm -r "$d"; exit 5
