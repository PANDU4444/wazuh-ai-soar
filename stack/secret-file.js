// Files with secrets (.env): only for the person who installed the stack, the system and the administrators of this computer.
// On Windows a new file takes over the rights of its folder, and outside your own user folder these let every account of the computer read and change it.
// The SOAR Control Panel does the same (soar_core.py, write_private).
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const WINDOWS = process.platform === 'win32';
// with the full path: Git Bash has a "whoami" of its own
const run = (cmd, args) => execFileSync(path.join(process.env.SystemRoot || 'C:/Windows', 'System32', cmd + '.exe'), args, { encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
const me = () => /S-1-[\d-]+/.exec(run('whoami', ['/user', '/fo', 'csv', '/nh']))[0];

// takes the rights away from everybody else; false = not possible here (a disk that knows no rights, for example)
function ownOnly(file) {
  try {
    if (WINDOWS) run('icacls', [file, '/inheritance:r', '/grant:r', '*' + me() + ':F', '*S-1-5-18:F', '*S-1-5-32-544:F']);
    else fs.chmodSync(file, 0o600);
    return true;
  } catch (e) { return false; }
}

// the rights first, then the secrets; and the old file stays until the new one is complete
function writeSecret(file, text) {
  const next = file + '.new';
  fs.writeFileSync(next, '', { mode: 0o600 });
  ownOnly(next);
  fs.writeFileSync(next, text);
  try { fs.renameSync(next, file); } catch (e) {                     // another program has it open: write into it as it is
    ownOnly(file);
    fs.writeFileSync(file, text);
    fs.unlinkSync(next);
  }
}

// who else has rights to it (Windows: their SIDs or the short names of SDDL; elsewhere: "group", "others"); null = cannot be found out
function othersOf(file) {
  try {
    if (!WINDOWS) { const m = fs.statSync(file).mode; return [m & 0o070 ? 'group' : '', m & 0o007 ? 'others' : ''].filter(Boolean); }
    const list = path.join(os.tmpdir(), 'soar-rights-' + process.pid + '-' + Date.now());
    run('icacls', [file, '/save', list]);
    const sddl = fs.readFileSync(list, 'utf16le');
    fs.unlinkSync(list);
    const mine = ['BA', 'SY', 'LA', 'OW', me()];
    return [...new Set([...sddl.matchAll(/\(A;[^;]*;[^;]*;[^;]*;[^;]*;([^;)]+)\)/g)].map((m) => m[1]))].filter((sid) => !mine.includes(sid));
  } catch (e) { return null; }
}

module.exports = { writeSecret, ownOnly, othersOf };
