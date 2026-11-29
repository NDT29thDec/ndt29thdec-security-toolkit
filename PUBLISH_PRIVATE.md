# Publish as a private GitHub repository

These steps create a **private** repository. They do not publish the source publicly.

## 1. Prerequisites

- Install Git.
- Install GitHub CLI (`gh`).
- Sign in with `gh auth login`.
- Extract this project ZIP into a working directory.

## 2. Create and push the private repository

Open a terminal in the extracted `ndt29thdec-security-toolkit` directory:

```bash
git init
git branch -M main
git add .
git commit -m "Initial release: NDT29thDec Security Toolkit v0.1.0"
gh repo create ndt29thdec-security-toolkit --private --source=. --remote=origin --push
```

If Git reports that your identity is unknown, configure your Git author name and email locally,
then retry the commit:

```bash
git config user.name "Your Name"
git config user.email "YOUR_VERIFIED_EMAIL"
```

## 3. Verify repository visibility

Open the repository on GitHub and confirm its visibility is **Private** in the repository settings.
Do not put a Personal Access Token, password, or private key in source code, README files, or commits.

## 4. Run locally before pushing

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
ndt29thdec-scan scan .
```

## 5. Optional GitHub Code Scanning

The `.github/workflows/security-scan.yml` workflow emits SARIF and attempts to upload it.
GitHub Code Scanning availability depends on repository/account eligibility and permissions.
Review workflow permissions and pin Actions to immutable commit SHAs before using it in a
high-assurance production environment.
