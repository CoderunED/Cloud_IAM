<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=28&pause=1000&color=00C8FF&center=true&vCenter=true&width=700&lines=Cloud+IAM+Attack+Graph;AI-Powered+IAM+Risk+Analyzer;Detect+Privilege+Escalation+Paths" alt="Typing SVG" />

<br/>

> **Most cloud breaches don't start with a zero-day. They start with an over-permissioned IAM role nobody noticed.**

<br/>

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![AWS IAM](https://img.shields.io/badge/AWS_IAM-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![Status](https://img.shields.io/badge/Status-Active-00C176?style=for-the-badge)

</div>

---

## 🔍 What Is This?

**Cloud IAM Attack Graph** is a cloud identity security tool that models AWS IAM relationships as an interactive attack graph — surfacing hidden privilege escalation paths, lateral movement risks, and misconfigured policies before attackers can exploit them.

Instead of manually auditing hundreds of IAM users, roles, and policies, this tool **automatically discovers your IAM environment, maps the relationships as a graph, and uses AI to generate human-readable attack narratives** explaining exactly what an attacker could do and how.

---

## ⚠️ The Problem It Solves

AWS IAM is powerful — and that's the problem. In real-world environments:

- A developer role can assume an admin role through a chain of 3 intermediate roles
- An S3 read policy contains a wildcard that grants unintended write access
- A forgotten service account has `iam:PassRole` — the key to full privilege escalation

These misconfigurations are invisible in the AWS console. This tool makes them **visible, explorable, and understandable**.

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     Cloud IAM Attack Graph               │
├──────────────┬──────────────┬──────────────┬────────────┤
│  collectors/ │  normalizer/ │ graph_engine/│  analysis/ │
│              │              │              │            │
│  boto3 IAM   │  Raw →       │  Build node/ │  Attack    │
│  discovery   │  structured  │  edge graph  │  path      │
│  pipeline    │  data model  │  from IAM    │  detection │
└──────┬───────┴──────┬───────┴──────┬───────┴─────┬──────┘
       │              │              │             │
       └──────────────┴──────────────┘             │
                         │                         │
                    ┌────▼─────┐             ┌─────▼──────┐
                    │   api/   │             │  AI Risk   │
                    │ FastAPI  │◄────────────│  Analyzer  │
                    └────┬─────┘             └────────────┘
                         │
              ┌──────────▼──────────┐
              │    ui-react/        │
              │  Interactive Graph  │
              │     Dashboard       │
              └─────────────────────┘
```

---

## 🚀 Key Features

- **🔍 Automated IAM Discovery** — Collects all users, roles, groups, and policies from AWS using `boto3`
- **🕸️ Attack Graph Engine** — Models IAM relationships as a directed graph to identify multi-hop attack paths
- **⚡ Privilege Escalation Detection** — Flags dangerous permission combinations (e.g., `iam:PassRole`, `sts:AssumeRole` chains)
- **🤖 AI-Generated Narratives** — Converts raw graph findings into plain-English attack stories
- **📊 Interactive Dashboard** — React-based UI for visual exploration of IAM relationships and blast radius
- **📁 Data Pipeline** — Raw → normalized → graph-ready data transformation layer

---

## 📁 Project Structure

```
Cloud_IAM/
├── collectors/        # AWS IAM data collection via boto3
├── normalizer/        # Raw data → structured graph model
├── graph_engine/      # Graph construction & traversal logic
├── analysis/          # Attack path detection algorithms
├── api/               # FastAPI backend (REST endpoints)
├── ui/                # Static frontend UI
├── ui-react/          # React-based interactive graph dashboard
├── data/              # Processed/structured data
└── raw/               # Raw AWS API responses
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| IAM Collection | Python, boto3, AWS SDK |
| Data Processing | Python, JSON normalization |
| Graph Engine | Python, graph traversal algorithms |
| Attack Analysis | Python, custom path-finding logic |
| Backend API | FastAPI |
| Frontend | React, JavaScript, CSS |
| Cloud Platform | AWS IAM |

---

## 🔐 Security Concepts Demonstrated

- **Privilege Escalation** via `iam:PassRole` + `sts:AssumeRole` chains
- **Lateral Movement** across IAM identities
- **Blast Radius Analysis** — what an attacker can reach from a compromised identity
- **Least Privilege Violations** — roles/users with permissions far exceeding their function
- **Zero Trust Principles** — every identity treated as a potential attack vector

---

## ⚙️ Setup & Usage

### Prerequisites
```bash
pip install boto3 fastapi uvicorn
aws configure  # Set up AWS credentials (read-only IAM permissions recommended)
```

### Run the Collector
```bash
cd collectors/
python collect_iam.py
```

### Start the API
```bash
cd api/
uvicorn main:app --reload
```

### Launch the Dashboard
```bash
cd ui-react/
npm install
npm start
```

---

## 📌 Use Cases

- **Security Engineers** — Audit IAM configurations before a penetration test
- **Cloud Security Teams** — Continuous monitoring for privilege escalation risks
- **DevSecOps** — Integrate IAM risk scoring into CI/CD pipelines
- **Students & Researchers** — Learn how IAM misconfigurations translate to real attack paths

---

## 👨‍💻 Author

**Ervin D'Souza** — MS Cybersecurity @ CCNY | Aspiring Cloud Security Engineer

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/ervindsouzaa)
[![Medium](https://img.shields.io/badge/Medium-HackTrace-000000?style=flat-square&logo=medium&logoColor=white)](https://medium.com/@ervindsouza08)
[![GitHub](https://img.shields.io/badge/GitHub-CoderunED-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/CoderunED)

---

## ⚠️ Disclaimer

This tool is built for **educational and authorized security research purposes only**. Always ensure you have explicit permission before running IAM discovery against any AWS environment. Never use against accounts you don't own.

---

<div align="center">

*"You don't get hacked. You get over-permissioned."*

![Visitor Count](https://komarev.com/ghpvc/?username=CoderunED&color=00c8ff&style=flat-square&label=Repo+Views)

</div>
