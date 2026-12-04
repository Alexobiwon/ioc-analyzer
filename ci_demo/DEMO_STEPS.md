# CI/CD demo: successful and failing runs

This folder is a separate, small repository used to show the pipeline
catching problems (deliverable 1b). Take a screenshot of the GitHub
**Actions** tab after each push.

## Setup

1. On GitHub create a new repository, e.g. `secure-ci-demo`.
2. Copy `password_checker.py` into it, and copy `demo-workflow.yml` to
   `.github/workflows/ci.yml`.
3. Commit and push:

```bash
git init
git add password_checker.py .github/workflows/ci.yml
git commit -m "Clean script with Pylint and Bandit workflow"
git branch -M main
git remote add origin https://github.com/<you>/secure-ci-demo.git
git push -u origin main
```

## Run 1 - both checks pass (screenshot)

Both jobs show a green check. Pylint reports 10.00/10; Bandit reports
"No issues identified".

## Run 2 - linter fails (screenshot)

```bash
cp failing_examples/lint_fail.py .
git add lint_fail.py && git commit -m "Add poorly styled script" && git push
```

The **Lint (Pylint)** job turns red (score about 4/10: missing docstrings,
multiple imports on one line, bad function name, unused variable). Bandit
still passes because the file has no security problems.

## Run 3 - linter fixed (optional screenshot)

```bash
git rm lint_fail.py && git commit -m "Remove lint failure" && git push
```

## Run 4 - static analysis fails (screenshot)

```bash
cp failing_examples/security_fail.py .
git add security_fail.py && git commit -m "Add insecure script" && git push
```

The **Static analysis (Bandit)** job turns red with B105 (hard-coded
password), B324 (MD5), B602 (shell=True command injection), B307 (eval)
and B404. Pylint still passes (10/10), which shows why a linter alone is not
a security control.

## Run 5 - back to green

```bash
git rm security_fail.py && git commit -m "Remove insecure script" && git push
```
