# VulnX-VAPT

### Find the Weakness. Measure the Risk.

**An Integrated Python-Based Framework for Vulnerability Assessment, Security Analysis, and Technical Reporting**

---

## 1. Project Overview

VulnX-VAPT is a Python-based command-line security assessment framework developed to facilitate structured reconnaissance, network port analysis, automated vulnerability assessment, risk evaluation, and security report generation within authorized testing environments.

The framework consolidates multiple security assessment components into a unified command-line interface, enabling users to examine exposed network services, collect target-related information, identify potential security weaknesses, correlate relevant observations with OWASP security categories, and organize assessment findings into a structured reporting format.

VulnX-VAPT is designed with modularity, extensibility, and operational clarity in mind. Its component-oriented architecture separates target validation, reconnaissance, scanning, vulnerability assessment, risk analysis, and reporting responsibilities, supporting maintainability and future enhancement.

The project is intended for cybersecurity education, controlled laboratory experimentation, and authorized security assessments.

> **Project Identity:** VulnX-VAPT
> **Tagline:** *Find the Weakness. Measure the Risk.*
> **Implementation Language:** Python
> **Execution Model:** Command-Line Interface (CLI)
> **Primary Domain:** Vulnerability Assessment and Security Analysis

---

## 2. Project Objectives

The primary objective of VulnX-VAPT is to establish a structured and extensible workflow for preliminary security assessment and the interpretation of potential vulnerabilities.

The project's objectives include:

* **Target Reconnaissance:** Acquire available network, DNS, and HTTP-related information to establish an initial understanding of the assessment target.
* **Network Port Analysis:** Examine selected network ports to identify accessible endpoints and obtain service-related information where available.
* **Automated Security Assessment:** Evaluate supported security configurations and identify indicators associated with potential weaknesses.
* **OWASP-Oriented Classification:** Associate relevant assessment findings with applicable OWASP categories to provide additional security context.
* **Evidence-Based Risk Evaluation:** Assess the potential significance of findings using available technical evidence and supported severity or scoring methodologies.
* **Structured Reporting:** Consolidate assessment observations and relevant risk information into a readable PDF report.
* **Modular Development:** Maintain distinct functional components to facilitate debugging, maintenance, testing, and subsequent feature development.

---

## 3. Core Capabilities

### 3.1 Reconnaissance and Information Gathering

The reconnaissance component collects available information associated with a specified target to establish a preliminary technical profile.

Depending on target accessibility and the implemented checks, the collected information may include:

* Hostname extraction and IP address resolution
* Reverse DNS lookup
* DNS record enumeration
* HTTP response status and response headers
* `robots.txt` availability
* Server and technology indicators
* Missing HTTP security header indicators

The collected information provides contextual evidence for subsequent assessment activities. Technology identification and configuration observations should not, by themselves, be interpreted as proof of a security vulnerability.

### 3.2 Network Port and Service Assessment

The scanning component examines selected network ports to determine their observed accessibility and collect service-related information where supported.

Potential capabilities include:

* TCP port scanning
* UDP port assessment
* Host discovery
* Operating system indicators
* Service identification
* Connection timeout handling
* Collection of available service banners

The accuracy and completeness of the results depend on the implemented scanning techniques, network conditions, target configuration, and available responses.

**Security consideration:** An accessible port does not inherently constitute a vulnerability. Its significance depends on the exposed service, intended functionality, configuration, and applicable security requirements.

### 3.3 Automated Vulnerability Assessment

The vulnerability assessment component performs configured security checks to identify observations that may indicate weaknesses in network services or web application configurations.

Assessment areas may include:

* HTTP security header configuration
* Potentially insecure service exposure
* HTTP method configuration
* TLS-related security indicators
* Server information disclosure
* Other implemented baseline security checks

The assessment process is intended to identify potential weaknesses without automatically treating every observation as a confirmed exploitable vulnerability.

Findings that require additional evidence should undergo manual verification before being classified as confirmed security issues.

### 3.4 OWASP Top 10:2025-Based Finding Classification

VulnX-VAPT includes an OWASP Top 10:2025-oriented classification module to associate relevant security assessment findings with applicable application security categories.

The module covers the following categories:

* **A01: Broken Access Control**
* **A02: Security Misconfiguration**
* **A03: Software Supply Chain Failures**
* **A04: Cryptographic Failures**
* **A05: Injection**
* **A06: Insecure Design**
* **A07: Authentication Failures**
* **A08: Software or Data Integrity Failures**
* **A09: Security Logging & Alerting Failures**
* **A10: Mishandling of Exceptional Conditions**

The module performs live baseline security checks where supported and maps relevant assessment findings to OWASP categories.

Some security issues cannot be reliably verified through external baseline checks alone. Such cases may be marked as not tested or require manual verification.

OWASP classification provides security context; it does not independently confirm vulnerability existence, exploitability, or business impact.


### 3.5 Risk Analysis and Severity Evaluation

The risk analysis component is intended to evaluate the security significance of assessment findings using available evidence and the implemented assessment logic.

Depending on the capabilities supported by the current implementation, this process may incorporate:

* Finding validation and evidence review
* Severity classification
* Potential technical impact
* Risk prioritization
* CVSS scoring where sufficient information is available
* Remediation guidance

Risk evaluation must account for the characteristics of the finding and the supporting evidence. A severity rating or numerical score should not be assigned merely because a particular keyword or configuration indicator is present.

Where the available evidence is insufficient, the result should remain qualified and subject to further validation.

### 3.6 Security Report Generation

The reporting component consolidates available assessment data into a structured PDF document.

Depending on the collected results and the implemented reporting functionality, the report may include:

* Assessment target information
* Reconnaissance observations
* Network scanning results
* Vulnerability assessment findings
* OWASP category associations
* Risk and severity information
* Technical observations and limitations
* Remediation recommendations

The generated report provides a documented record of the assessment results. Its completeness depends on the successful execution of the relevant modules and the availability of their outputs.

---

## 4. Technology Stack

| Technology                                  | Functional Role                                 |
| ------------------------------------------- | ----------------------------------------------- |
| Python                                      | Core application implementation                 |
| Python Socket API                           | Network connection handling and port assessment |
| dnspython                                   | DNS queries and DNS record resolution           |
| urllib and related standard-library modules | HTTP communication and response analysis        |
| ReportLab                                   | Programmatic PDF document generation            |
| Git                                         | Source control and change tracking              |
| GitHub                                      | Repository hosting and project distribution     |

The precise dependency requirements are maintained in `requirements.txt`. The final dependency list should reflect the libraries actually required by the application and its installed components.

---

## 5. System Architecture

VulnX-VAPT follows a modular architecture designed to separate reconnaissance, network scanning, vulnerability assessment, risk analysis, and security report generation into distinct functional components.

The following diagram illustrates the high-level architecture and logical relationships between the principal components of the framework.

<p align="center">
  <img src="doc/Architecture.png" alt="VulnX-VAPT System Architecture" width="900">
</p>

*Figure 1: High-Level System Architecture of VulnX-VAPT*

---

## 6. Repository Structure

VulnX-VAPT follows a modular project structure that separates command-line interaction, target validation, reconnaissance, network scanning, vulnerability assessment, risk analysis, and documentation.

```text
VulnX-VAPT/
│
├── main.py
├── README.md
├── PROJECT_DOCUMENTATION.md
├── requirements.txt
├── .gitignore
│
├── cli/
│   ├── menu.py
│   └── exit_module.py
│
├── core/
│   └── validator.py
│
├── recon/
│   └── reconnaissance.py
│
├── scanner/
│   ├── host_discovery.py
│   ├── os_detection.py
│   ├── port_scanner.py
│   └── udp_scanner.py
│
├── vulnerability/
│   ├── assessment.py
│   └── owasp_top10.py
│
├── analysis/
│   └── risk_analysis.py
│
└── doc/
    └── Architecture.png
```

### Component Responsibilities

| Component                      | Responsibility                                                                     |
| ------------------------------ | ---------------------------------------------------------------------------------- |
| `main.py`                      | Application entry point and integration of assessment modules                      |
| `cli/menu.py`                  | Displays the application banner and command-line menu                              |
| `cli/exit_module.py`           | Handles application exit functionality                                             |
| `core/validator.py`            | Validates user input, menu choices, and assessment targets                         |
| `recon/reconnaissance.py`      | Performs reconnaissance, DNS enumeration, and technology fingerprinting            |
| `scanner/host_discovery.py`    | Performs host discovery                                                            |
| `scanner/os_detection.py`      | Collects operating system indicators                                               |
| `scanner/port_scanner.py`      | Performs TCP port scanning and supported service identification                    |
| `scanner/udp_scanner.py`       | Performs UDP port assessment                                                       |
| `vulnerability/assessment.py`  | Performs configured vulnerability and security baseline checks                     |
| `vulnerability/owasp_top10.py` | Performs OWASP Top 10:2025-oriented baseline checks and finding classification     |
| `analysis/risk_analysis.py`    | Evaluates findings, assesses risk, and calculates CVSS v3.1 scores where supported |
| `doc/Architecture.png`         | Contains the project's system architecture diagram                                 |
| `requirements.txt`             | Lists the project's Python dependencies                                            |
| `README.md`                    | Provides project overview, installation instructions, and usage information        |
| `PROJECT_DOCUMENTATION.md`     | Contains detailed project documentation                                            |
| `.gitignore`                   | Specifies files and directories excluded from Git tracking                         |



## 7. Installation and Environment Setup

### Prerequisites

Before installing the application, ensure that the following requirements are satisfied:

* Python is installed and available from the command line.
* Git is available if repository cloning is required.
* Required Python packages can be installed in the execution environment.
* Network connectivity is available for checks that require remote communication.
* The intended target falls within an explicitly authorized testing scope.

### Step 1: Clone the Repository

```bash
git clone https://github.com/Himanshu-x78/VulnX-VAPT.git
```

### Step 2: Enter the Project Directory

```bash
cd VulnX-VAPT
```

### Step 3: Install Dependencies

```bash
python -m pip install -r requirements.txt
```

On Windows systems using the Python launcher:

```powershell
py -m pip install -r requirements.txt
```

Using a dedicated virtual environment is recommended to isolate project dependencies from other Python applications.

### Step 4: Launch the Application

```bash
python main.py
```

Alternatively, on Windows:

```powershell
py main.py
```

Successful execution depends on the availability of the required modules, compatible dependencies, and a correctly configured Python environment.

---

## 8. Command-Line Interface and Operational Workflow

The application provides a menu-driven interface for accessing its principal assessment functions.

| Option | Operation                | Purpose                                             |
| ------ | ------------------------ | --------------------------------------------------- |
| 1      | Reconnaissance           | Collect available target information                |
| 2      | Port Scanning            | Examine selected network ports                      |
| 3      | Vulnerability Assessment | Identify potential security weaknesses              |
| 4      | Risk Analysis            | Evaluate existing findings and associated risk      |
| 5      | Generate Report          | Produce a PDF report from available assessment data |
| 6      | Exit                     | Terminate the application                           |

### General Assessment Procedure

1. Launch the application.
2. Select an available assessment operation.
3. Supply the requested target information.
4. Execute the selected checks within the authorized scope.
5. Review the resulting observations.
6. Perform additional assessment operations where appropriate.
7. Validate significant findings and review their limitations.
8. Generate the report when the required assessment data is available.

For initial testing, a local laboratory target such as `127.0.0.1` may be used where the relevant services are configured.

The precise inputs, outputs, and execution requirements of each operation depend on its implementation.

---

## 9. Assessment Results and Interpretation

VulnX-VAPT is designed to assist with preliminary security analysis. Its output should be interpreted in the context of the evidence collected and the limitations of the underlying checks.

The following distinctions are important:

* **Observation:** A condition detected during an assessment.
* **Potential Weakness:** An observation that may indicate an undesirable security configuration or implementation.
* **Validated Vulnerability:** A weakness supported by sufficient evidence and appropriate verification.
* **Severity:** A classification of the seriousness of a finding under a defined assessment methodology.
* **Risk:** An evaluation of potential adverse consequences in the relevant technical and operational context.

These concepts are related but not interchangeable. An automated observation should not be represented as a validated vulnerability without sufficient supporting evidence.

---

## 10. Reporting and Documentation

The PDF reporting component is intended to present assessment results in a consistent and reviewable format.

A report may provide an overview of the target, the checks performed, the observations identified, and any risk-related information supported by the assessment data.

Report consumers should review:

* Whether the relevant assessment modules completed successfully
* Whether findings contain sufficient supporting evidence
* Whether severity ratings are justified
* Whether manual validation remains outstanding
* Whether the recommended remediation is appropriate to the target environment

The report should be treated as a technical assessment artifact rather than an unconditional guarantee of system security.

---

## 11. Limitations and Assessment Constraints

As an automated security assessment project, VulnX-VAPT is subject to several limitations.

* Detection coverage is limited to the checks implemented in the application.
* Network filtering, access restrictions, and connection timeouts may affect results.
* Service identification and technology indicators may be incomplete or inaccurate.
* An exposed network port does not inherently represent a security weakness.
* OWASP mapping does not independently establish vulnerability validity.
* Reliable risk and CVSS calculations require sufficient supporting information and correctly implemented scoring logic.
* Some findings require manual verification and environment-specific analysis.
* Results depend on the target's configuration, accessibility, and observed behavior.

The absence of detected findings must not be interpreted as proof that a system is secure.

---

## 12. Security, Authorization, and Responsible Use

VulnX-VAPT is intended exclusively for authorized security assessments, educational exercises, and controlled testing environments.

Users must obtain the necessary permission before examining any system, network, or application. All assessment activities should remain within the explicitly approved scope.

Users are responsible for ensuring that their activities comply with applicable laws, organizational policies, and operational constraints.

Recommended practices include:

* Establishing authorization and scope before testing
* Using controlled laboratory environments for experimentation
* Avoiding disruptive activity against production systems without explicit approval
* Protecting assessment reports and sensitive findings
* Independently validating significant security observations
* Documenting limitations and unresolved findings transparently

The availability of the source code does not grant permission to assess third-party systems.

---

## 13. Potential Development Roadmap

Potential areas for further development include:

* Expanded reconnaissance and service identification
* Improved scan reliability and error handling
* Additional security configuration checks
* More comprehensive evidence collection
* Enhanced risk evaluation and scoring validation
* Customizable report templates
* Automated regression testing
* Improved cross-platform compatibility
* Distribution through a packaged Windows executable

These items represent potential future enhancements and are not assertions that the corresponding functionality is already implemented.

---

## 14. Project Maintenance and Contributions

The project can be maintained through version-controlled source code changes and documented development practices.

Potential contributions should prioritize:

* Code correctness and maintainability
* Clear separation between assessment components
* Evidence-driven finding classification
* Accurate risk interpretation
* Reproducible testing
* Reliable dependency management
* Consistent documentation

Changes to assessment logic should be tested in an authorized environment before being incorporated into a published release.

---

## 15. Author and Repository

**Project:** VulnX-VAPT
**Tagline:** *Find the Weakness. Measure the Risk.*
**Repository:** [Himanshu-x78/VulnX-VAPT](https://github.com/Himanshu-x78/VulnX-VAPT)

For the latest source code, project updates, and documented changes, refer to the repository.

---

### Disclaimer

VulnX-VAPT is a security assessment project intended for authorized testing and educational use. Its results are dependent on the implemented checks, collected evidence, and operating conditions. It does not guarantee comprehensive vulnerability detection or the absence of security risks.

Users are responsible for obtaining appropriate authorization and validating assessment results before making security-related decisions.

