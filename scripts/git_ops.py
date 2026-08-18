"""
scripts/git_ops.py
Helper script to execute git operations cleanly.
"""
import os
import sys
import subprocess

tools_dir = os.path.expanduser(r"~\.tools\git")
git_exe = os.path.join(tools_dir, "cmd", "git.exe")

def run_git(args, cwd=None):
    if cwd is None:
        cwd = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    cmd = [git_exe] + args
    print(f"Running: {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if res.stdout:
        print(res.stdout)
    if res.stderr:
        print(res.stderr, file=sys.stderr)
    return res.returncode == 0

if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    
    if action == "init_and_commit":
        run_git(["init"])
        run_git(["config", "user.name", "Aswangga Prabaswara"])
        run_git(["config", "user.email", "aswanggaprabaswara@gmail.com"])
        run_git(["branch", "-M", "main"])
        run_git(["add", "."])
        run_git(["commit", "-m", "feat: Complete Executive SOC Command Cockpit with NIST SP 800-61 & Endsley SA Triage"])
        run_git(["status"])
    elif action == "remote_get":
        run_git(["remote", "-v"])
    else:
        run_git(sys.argv[1:])
