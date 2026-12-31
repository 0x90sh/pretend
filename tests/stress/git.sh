# A Git workload with fixed names and dates, so that all hashes are reproducible.
d=$(mktemp -d) && [ -n "$d" ] || exit 99; export HOME="$d" GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_EDITOR=true LC_ALL=C
export GIT_AUTHOR_NAME=T GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=T GIT_COMMITTER_EMAIL=t@example.invalid
t=1767225600; tick() { t=$((t + 60)); export GIT_AUTHOR_DATE="$t +0000" GIT_COMMITTER_DATE="$t +0000"; }
cd "$d" || exit 99; git config --global core.autocrlf false; git config --global protocol.file.allow always; git config --global core.fsmonitor false; git config --global advice.detachedHead false
git init -q -b main r; cd r
for i in 1 2 3 4 5 6 7 8; do tick; seq $((i * 40)) > n.txt; echo "f$i" > f$i; [ $i -ge 5 ] && echo bad >> n.txt; git add -A; git commit -qm "step $i"; done
git tag -a v1 -m one HEAD~4; git log --oneline | cat; git describe
git bisect start HEAD HEAD~7 > /dev/null 2>&1; git bisect run sh -c '! grep -q bad n.txt' 2>&1 | grep 'first bad' ; git bisect reset -q 2> /dev/null
git checkout -q -b side HEAD~2; tick; sed -i '1s/1/one/' n.txt; git commit -qam "side one"; tick; echo x > new; git add new; git commit -qm "side two"
tick; git rebase main 2>&1 | tail -1 | tr '\r' '\n' | tail -1; git log --format='%h %s' -3 | cat
git checkout -q main; tick; sed -i '1s/1/eins/' n.txt; git commit -qam "main one"; tick; git merge side 2>&1 | tail -2; git status --short
git checkout -q --theirs n.txt; git add n.txt; git commit -qm "merged"; git log --graph --format='%h %p %s' -6 | cat
echo work >> f1; git stash -q; git stash list --format=%gs | cat; git stash pop -q; git diff --stat | cat; git checkout -q f1
git worktree add -q ../w v1; ls ../w | tr '\n' ' '; echo; git worktree remove ../w
git clone -q "file://$d/r" ../c 2>&1; cd ../c; tick; echo c > c.txt; git add .; git commit -qm "from the copy"; git push -q origin HEAD:refs/heads/copy 2>&1; cd ../r; git branch -v | cat
tick; git cherry-pick copy > /dev/null; git show --stat --format=%s HEAD | cat; git blame -s -L1,2 n.txt | cat
git gc -q; git fsck --full 2>&1; git count-objects -v | grep -E 'count|in-pack'; git bundle create -q ../b main 2>&1; git bundle verify -q ../b 2>&1 | tail -1
git archive --format=tar HEAD | git hash-object --stdin; git diff --word-diff HEAD~1 HEAD -- c.txt | tail -1; git shortlog -s HEAD | cat; git rev-list --all --count
git grep -n one HEAD -- n.txt | cat; git log -S bad --format=%s -- n.txt | cat; git ls-tree -r HEAD | git hash-object --stdin; git rev-parse HEAD
cd /; rm -rf "$d"; exit 6
