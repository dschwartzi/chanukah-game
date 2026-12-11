#!/usr/bin/env python3
"""Encrypt the family roster (names + photos) and the music with the passcode.

Usage:
  CODE=<passcode> ROSTER=/path/to/private/roster.json [MUSIC=/path/to/music.mp3] \
      python3 tools/build_roster.py .

roster.json lives OUTSIDE the repo and looks like:
  [
    {"name": "אבא", "en": "Dad", "photo": "photos/dad.jpg", "mod": true},
    {"name": "נועה", "en": "Noa", "photo": null}
  ]
- "en" is optional (English-mode spelling); "photo" is relative to roster.json.
- Order = display order. Players get ids p1, p2, ... in that order.

Writes <outdir>/roster.enc.json and <outdir>/music.enc (both with a fresh salt,
so always commit them together). Photos are shrunk to ~300 px JPEG under 25 KB
(macOS `sips`); music is re-encoded to 64 kbps stereo if ffmpeg is installed.
Needs: pip install cryptography
"""
import base64, json, os, secrets, shutil, subprocess, sys, tempfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITER = 200_000
MAX_PHOTO = 25_000


def b64(b): return base64.b64encode(b).decode()


def key_for(code, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(code.encode())


def shrink(path):
    data = open(path, 'rb').read()
    if not shutil.which('sips'):
        return data
    tmp = tempfile.mkdtemp()
    out = os.path.join(tmp, 'p.jpg')
    for size, q in [(300, 70), (300, 55), (260, 50), (220, 45), (180, 40)]:
        subprocess.run(['sips', '-Z', str(size), '-s', 'format', 'jpeg', '-s', 'formatOptions', str(q), path, '--out', out],
                       check=True, capture_output=True)
        data = open(out, 'rb').read()
        if len(data) <= MAX_PHOTO:
            break
    shutil.rmtree(tmp)
    return data


def main():
    code = os.environ.get('CODE')
    roster_path = os.environ.get('ROSTER')
    if not code or not roster_path:
        sys.exit('Set CODE=<passcode> and ROSTER=<path to roster.json>')
    outdir = sys.argv[1] if len(sys.argv) > 1 else '.'
    base = os.path.dirname(os.path.abspath(roster_path))
    people = json.load(open(roster_path, encoding='utf-8'))

    roster = []
    for i, p in enumerate(people, 1):
        photo = None
        if p.get('photo'):
            src = os.path.join(base, p['photo'])
            if os.path.exists(src):
                photo = 'data:image/jpeg;base64,' + b64(shrink(src))
            else:
                print(f'  ! missing photo for {p["name"]}: {src} (letter avatar instead)')
        item = {'id': f'p{i}', 'name': p['name'], 'photo': photo}
        if p.get('en'): item['en'] = p['en']
        if p.get('mod'): item['mod'] = True
        roster.append(item)
    if not any(r.get('mod') for r in roster):
        sys.exit('At least one participant needs "mod": true')

    salt = secrets.token_bytes(16)
    key = key_for(code, salt)
    iv = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(iv, json.dumps(roster, ensure_ascii=False).encode(), None)
    with open(os.path.join(outdir, 'roster.enc.json'), 'w') as f:
        json.dump({'v': 1, 'iter': ITER, 'salt': b64(salt), 'iv': b64(iv), 'ct': b64(ct)}, f)
    print(f'roster.enc.json: {len(roster)} players, {sum(1 for r in roster if r["photo"])} photos, '
          f'hosts: {", ".join(r["name"] for r in roster if r.get("mod"))}')

    music_out = os.path.join(outdir, 'music.enc')
    music = os.environ.get('MUSIC')
    if music:
        data = open(music, 'rb').read()
        if shutil.which('ffmpeg'):
            tmp = tempfile.mkdtemp()
            out = os.path.join(tmp, 'm.mp3')
            subprocess.run(['ffmpeg', '-y', '-loglevel', 'error', '-i', music, '-vn', '-ac', '2', '-b:a', '64k', out], check=True)
            data = open(out, 'rb').read()
            shutil.rmtree(tmp)
        iv = secrets.token_bytes(12)
        with open(music_out, 'wb') as f:
            f.write(iv + AESGCM(key).encrypt(iv, data, None))
        print(f'music.enc: {len(data)//1024} KB')
    elif os.path.exists(music_out):
        os.remove(music_out)
        print('music.enc removed (no MUSIC given): the built-in synth loop will play')


if __name__ == '__main__':
    main()
