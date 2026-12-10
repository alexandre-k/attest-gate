#!/usr/bin/env python3
"""Check GrapheneOS's published signing keys against the keys pinned in src/sync.rs.

Exit 0 and print nothing to update when they match. When GrapheneOS publishes a new
allowed_signers, accept it only if its signature verifies with a key that is pinned
today (GrapheneOS signs a new allowed_signers with the previous key), and only if
attestation.json verifies with the new file. Then rewrite GRAPHENEOS_SSH_PUBKEYS and
write a summary to $GITHUB_OUTPUT for the PR. Any failed check exits non-zero, so the
workflow run fails and GitHub notifies the repository owner.
"""
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

SYNC_RS = "src/sync.rs"
IDENTITY = "contact@grapheneos.org"
BASE = "https://releases.grapheneos.org/"
# GrapheneOS names the signature after the signing key's type; try the usual names.
SIG_NAMES = [
    "allowed_signers.sig",
    "allowed_signers.ed25519.sig",
    "allowed_signers.p521.sig",
    "allowed_signers.ecdsa.sig",
]
BLOCK = re.compile(
    r"(pub const GRAPHENEOS_SSH_PUBKEYS: &\[&str\] = &\[\n)(.*?)(\n\];)", re.S
)


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def pinned_keys(src):
    body = BLOCK.search(src).group(2)
    return re.findall(r'"([a-z0-9-]+ [A-Za-z0-9+/=]+) ' + re.escape(IDENTITY) + '"', body)


def published_keys(allowed_signers):
    keys = []
    for line in allowed_signers.decode().splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == IDENTITY:
            keys.append(f"{parts[1]} {parts[2]}")
    return keys


def ssh_verify(signers_text, namespace, sig, data, tmp):
    sf = os.path.join(tmp, "signers")
    sg = os.path.join(tmp, "sig")
    open(sf, "w").write(signers_text)
    open(sg, "wb").write(sig)
    r = subprocess.run(
        ["ssh-keygen", "-Y", "verify", "-f", sf, "-I", IDENTITY, "-n", namespace, "-s", sg],
        input=data, capture_output=True,
    )
    return r.returncode == 0, (r.stdout + r.stderr).decode().strip()


def fingerprint(key, tmp):
    p = os.path.join(tmp, "k.pub")
    open(p, "w").write(key + "\n")
    return subprocess.run(["ssh-keygen", "-lf", p], capture_output=True, text=True).stdout.split()[1]


def main():
    src = open(SYNC_RS).read()
    pinned = pinned_keys(src)
    if not pinned:
        sys.exit("no pinned keys found in " + SYNC_RS)
    allowed = fetch(BASE + "allowed_signers")
    if allowed is None:
        sys.exit("allowed_signers not found")
    published = published_keys(allowed)
    if not published:
        sys.exit("allowed_signers lists no key for " + IDENTITY)
    if set(published) == set(pinned):
        print("pinned keys match allowed_signers; nothing to do")
        return

    with tempfile.TemporaryDirectory() as tmp:
        pinned_signers = "".join(f"{IDENTITY} {k}\n" for k in pinned)
        vouched = None
        for name in SIG_NAMES:
            sig = fetch(BASE + name)
            if sig is None:
                continue
            ok, out = ssh_verify(pinned_signers, "allowed signers", sig, allowed, tmp)
            print(f"{name}: {out}")
            if ok:
                vouched = (name, out)
                break
        if not vouched:
            sys.exit("new allowed_signers is NOT signed by any pinned key: refusing to update")

        new_signers = "".join(f"{IDENTITY} {k}\n" for k in published)
        att = fetch("https://grapheneos.org/attestation.json")
        att_sig = fetch("https://grapheneos.org/attestation.json.sig")
        ok, out = ssh_verify(new_signers, "attestation keys", att_sig, att, tmp)
        print(f"attestation.json: {out}")
        if not ok:
            sys.exit("attestation.json does not verify with the new allowed_signers")

        # Keep allowed_signers order; GrapheneOS lists the current key first.
        lines = []
        for k in published:
            lines.append(f"    // {k.split()[0]}, {fingerprint(k, tmp)}")
            lines.append(f'    "{k} {IDENTITY}",')
        new_src = BLOCK.sub(lambda m: m.group(1) + "\n".join(lines) + m.group(3), src)
        open(SYNC_RS, "w").write(new_src)

        added = [fingerprint(k, tmp) for k in published if k not in pinned]
        removed = [fingerprint(k, tmp) for k in pinned if k not in published]
        summary = (
            f"GrapheneOS published a new `allowed_signers`.\n\n"
            f"- Added: {', '.join(added) or 'none'}\n"
            f"- Removed: {', '.join(removed) or 'none'}\n"
            f"- `{vouched[0]}` verifies with a currently pinned key: `{vouched[1]}`\n"
            f"- `attestation.json` verifies with the new keys: `{out}`\n"
        )
        print(summary)
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a") as f:
                f.write("changed=true\nsummary<<EOF\n" + summary + "EOF\n")


if __name__ == "__main__":
    main()
