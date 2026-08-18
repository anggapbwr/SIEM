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
    res = subprocess.run(cmd, cwd=cwd, text=True)
    return res.returncode == 0

if __name__ == "__main__":
    if len(sys.argv) > 1:
        action = sys.argv[1]
        if action == "init_and_commit":
            run_git(["init"])
            run_git(["config", "user.name", "Aswangga Prabaswara"])
            run_git(["config", "user.email", "aswanggaprabaswara@gmail.com"])
            run_git(["branch", "-M", "main"])
            run_git(["add", "."])
            run_git(["commit", "-m", "feat: Complete Executive SOC Command Cockpit with NIST SP 800-61 & Endsley SA Triage"])
            run_git(["status"])
        elif action == "push_with_token" and len(sys.argv) > 2:
            token = sys.argv[2]
            repo_url = f"https://{token}@github.com/anggapbwr/SIEM.git"
            run_git(["push", "-u", repo_url, "main"])
        else:
            run_git(sys.argv[1:])
    else:
        run_git(["status"])
