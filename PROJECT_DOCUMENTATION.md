# VulnX-VAPT

### Technical Project Documentation

**Tagline:** *Find the Weakness. Measure the Risk.*

---

## 1. Project Overview

VulnX-VAPT is a Python-based, modular security assessment framework designed to consolidate reconnaissance, network scanning, vulnerability assessment, OWASP Top 10 categorization, risk analysis, and structured report generation within a unified command-line interface.

The framework is intended to facilitate the systematic examination of authorized targets by gathering relevant technical observations, identifying potential security weaknesses, evaluating available evidence, and presenting assessment outcomes in a structured and interpretable format.

VulnX-VAPT emphasizes modularity, evidence-oriented analysis, and risk-aware reporting. Its architecture separates individual assessment responsibilities into dedicated components, thereby improving maintainability and enabling the independent execution of supported assessment operations.

The framework is designed primarily for cybersecurity education, controlled laboratory experimentation, defensive security analysis, and authorized vulnerability assessment activities.

Automated findings should be interpreted in the context of their supporting evidence. The framework does not guarantee exhaustive vulnerability discovery, and observations requiring additional verification must not be represented as confirmed vulnerabilities without sufficient justification.

## 2. Project Objectives

The principal objectives of VulnX-VAPT are as follows:

1. **Reconnaissance and Information Gathering:** Acquire relevant target information through supported hostname resolution, DNS enumeration, HTTP response inspection, and technology-indicator analysis.

2. **Network and Port Assessment:** Examine selected network ports and supported host characteristics to identify potentially accessible services and establish an initial understanding of the target's network exposure.

3. **Security Weakness Identification:** Evaluate implemented security indicators and identify conditions that may warrant further investigation.

4. **OWASP Top 10:2025 Classification:** Associate relevant security assessment findings with applicable categories from the OWASP Top 10:2025 framework using the project's implemented mapping logic. This classification provides a standardized reference for organizing web application security observations and supporting further investigation.

5. **Evidence-Oriented Risk Analysis:** Assess the potential implications of identified conditions using available evidence, contextual information, and supported assessment logic.

6. **CVSS v3.1 Integration:** Incorporate CVSS v3.1 scoring where the implementation supports the calculation and sufficient information is available to justify the required metrics.

7. **Automated Assessment Reporting:** Consolidate available reconnaissance, scanning, vulnerability, and risk-analysis results into a structured PDF report.

8. **Modular Software Architecture:** Maintain a logical separation between user interaction, input validation, reconnaissance, scanning, vulnerability assessment, risk analysis, and report generation.

9. **Assessment Transparency:** Distinguish between observed conditions, potential vulnerabilities, findings requiring validation, and conclusions supported by sufficient evidence.

## 3. Technology Stack

VulnX-VAPT is developed primarily in Python and employs specialized libraries for selected assessment and reporting operations.

| Technology             | Technical Purpose                                               |
| ---------------------- | --------------------------------------------------------------- |
| Python 3               | Core implementation language and application runtime            |
| Command-Line Interface | Menu-driven interaction and assessment selection                |
| dnspython              | DNS resolution and record-related operations, where implemented |
| ReportLab              | Programmatic PDF document generation                            |
| Pillow                 | Image-processing functionality, where utilized                  |
| charset-normalizer     | Character-encoding detection where required                     |
| Git                    | Source-code version control                                     |
| GitHub                 | Repository hosting and source-code distribution                 |

The final dependency inventory should be aligned with the actual imports and runtime requirements of the released source code. Packages included only as transitive dependencies should not automatically be described as direct project dependencies.

## 4. System Architecture

### 4.1 Architectural Overview

The framework follows a modular architecture in which the application entry point coordinates user interaction and invokes the appropriate assessment components.

The principal architectural layers comprise:

* Application orchestration.
* Command-line interaction.
* Input validation.
* Reconnaissance.
* Host and port scanning.
* Vulnerability assessment.
* OWASP classification.
* Risk analysis.
* Assessment report generation.

The architecture diagram is maintained at:

`doc/Architecture.png`

![VulnX-VAPT System Architecture](doc/Architecture.png)

The diagram represents the logical organization of the framework. It should not be interpreted as evidence that all modules execute automatically in a fixed sequence; execution depends on the application's implemented control flow and the operation selected by the user.

### 4.2 Architectural Components

#### 4.2.1 Application Orchestration — `main.py`

The main entry point coordinates application initialization, menu-driven execution, input collection, and interaction with the relevant project modules.

It serves as the principal integration point between the user-facing interface and the framework's underlying assessment functionality.

#### 4.2.2 Command-Line Interface — `cli/menu.py`

The CLI component provides the application's presentation layer, including the startup banner and operational menu.

It enables users to select supported assessment activities and interact with the application through a terminal-based interface.

#### 4.2.3 Input Validation — `core/validator.py`

The validation component provides reusable functions for validating menu selections and target input.

Its purpose is to reduce invalid input and ensure that supplied values satisfy the application's implemented validation rules before being processed by subsequent components.

Input validation does not establish ownership of, or authorization to assess, the specified target.

#### 4.2.4 Reconnaissance — `recon/reconnaissance.py`

The reconnaissance component collects supported information concerning the target's identity, DNS configuration, web responses, and technology indicators.

Its outputs provide contextual information that may assist subsequent assessment activities and contribute to the consolidated report.

#### 4.2.5 Network Scanning — `scanner/`

The scanning subsystem contains components responsible for supported host discovery, operating-system identification, TCP port scanning, and UDP port scanning.

Its findings provide information about observed network exposure and service accessibility. The reliability of each observation depends on the implemented detection technique and the target's response behavior.

#### 4.2.6 Vulnerability Assessment — `vulnerability/assessment.py`

The vulnerability assessment component evaluates implemented security checks and organizes potentially significant observations.

Its findings provide the input for further interpretation, validation, classification, and risk analysis, subject to the interfaces implemented in the current source code.

#### 4.2.7 OWASP Classification — `vulnerability/owasp_top10.py`

The OWASP classification component maps relevant security assessment findings to applicable categories from the **OWASP Top 10:2025** framework.

The module works with the vulnerability assessment functionality to categorize observations according to the mapping rules implemented in the source code.

Its responsibilities include:

* Using OWASP Top 10:2025 as the intended classification reference.
* Mapping relevant security observations to applicable OWASP categories.
* Preserving the context of findings for subsequent analysis.
* Supporting consistent categorization of assessment results.

OWASP categorization does not independently confirm that a vulnerability exists, establish exploitability, or determine its severity. Findings must be interpreted according to their supporting evidence and validation status.

The actual mapping coverage depends on the categories and rules implemented in `vulnerability/owasp_top10.py`.


#### 4.2.8 Risk Analysis — `analysis/`

The risk-analysis subsystem evaluates available findings, considers their potential security implications, and provides severity assessments or remediation guidance where supported.

CVSS v3.1 calculations should be reported only when the implementation and available evidence justify the necessary scoring inputs.

#### 4.2.9 Report Generation — `reports/`

The reporting subsystem organizes available assessment information into a structured PDF document intended to support technical review, documentation, and remediation planning.

The exact report contents and destination are governed by the implemented reporting logic.

## 5. Project Directory Structure

The following structure reflects the repository layout previously shared and should be reconciled with the final source tree before publication.

```text
VulnX-VAPT/
├── main.py
├── README.md
├── PROJECT_DOCUMENTATION.md
├── requirements.txt
├── .gitignore
│
├── cli/
│   └── menu.py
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
│   ├── owasp_top10.py
│   └── __init__.py
│
├── analysis/
├── reports/
├── output/
└── doc/
    └── Architecture.png
```

### 5.1 Directory Responsibilities

| Path               | Responsibility                                                      |
| ------------------ | ------------------------------------------------------------------- |
| `main.py`          | Application entry point and module coordination                     |
| `cli/`             | Command-line presentation and menu operations                       |
| `core/`            | Shared validation utilities                                         |
| `recon/`           | Reconnaissance and information-gathering functionality              |
| `scanner/`         | Host discovery, operating-system detection, and network scanning    |
| `vulnerability/`   | Security assessment and OWASP category mapping                      |
| `analysis/`        | Risk-analysis functionality                                         |
| `reports/`         | Assessment report generation                                        |
| `output/`          | Generated assessment artifacts, where configured                    |
| `doc/`            | Project documentation assets and architecture diagram               |
| `requirements.txt` | Python dependency declarations                                      |
| `.gitignore`       | Exclusion rules for generated files and local development artifacts |

## 6. Installation and Environment Configuration

### 6.1 Prerequisites

The following prerequisites are recommended:

* A compatible Python 3 installation.
* Git, if the repository is to be cloned.
* A terminal or command-line environment.
* Network connectivity to the authorized assessment target, where required.
* The Python dependencies specified in `requirements.txt`.

### 6.2 Repository Acquisition

Clone the repository:

```bash
git clone https://github.com/Himanshu-x78/VulnX-VAPT.git
```

Navigate to the project directory:

```bash
cd VulnX-VAPT
```

Alternatively, obtain the repository archive from GitHub and extract its contents into a local directory.

### 6.3 Virtual Environment Configuration

Creating an isolated virtual environment is recommended to prevent dependency conflicts with other Python applications.

On Windows:

```powershell
py -m venv .venv
```

Activate the environment in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

If activation is restricted by the system's execution policy, use an appropriate activation method or invoke the virtual environment's Python executable directly.

### 6.4 Dependency Installation

Upgrade the package installer:

```bash
python -m pip install --upgrade pip
```

Install the declared dependencies:

```bash
python -m pip install -r requirements.txt
```

Successful installation should be verified before application execution. Dependency compatibility may vary according to the Python version and operating system.

### 6.5 Syntax Verification

Execute the following command from the repository root:

```bash
python -m compileall .
```

This command checks Python files for syntax-compilation errors. It does not establish functional correctness, successful network operations, or the absence of runtime exceptions.

## 7. Operational Usage

### 7.1 Application Initialization

Launch the application from the project root:

```bash
python main.py
```

On Windows, the following command may also be used:

```powershell
py main.py
```

If initialization succeeds, the application should display its command-line interface and available menu options.

### 7.2 Menu Operations

The previously shared menu exposes the following operations:

| Option | Operation                | Description                                         |
| ------ | ------------------------ | --------------------------------------------------- |
| 1      | Reconnaissance           | Collect supported target information                |
| 2      | Port Scanning            | Examine configured ports and report observed states |
| 3      | Vulnerability Assessment | Execute implemented security checks                 |
| 4      | Risk Analysis            | Evaluate findings and available risk information    |
| 5      | Generate Report          | Produce a PDF from available assessment data        |
| 6      | Exit                     | Terminate the application                           |

The precise prompts, processing sequence, and output formats depend on the current implementation.

### 7.3 Target Specification

The application may request a hostname, IP address, or URL, depending on the selected operation.

Web-oriented checks generally require a suitable URL, whereas host-oriented checks may accept an IP address or hostname. The actual supported input formats are determined by the validation and assessment modules.

Only systems within the user's authorized testing scope should be assessed.

### 7.4 Recommended Assessment Procedure

A general assessment procedure is:

1. Initialize the application.
2. Select the required assessment operation.
3. Supply an authorized target in the requested format.
4. Review the resulting reconnaissance or scanning observations.
5. Execute the relevant vulnerability checks.
6. Examine available findings and their evidence.
7. Perform risk analysis where supported.
8. Generate a PDF report if required.
9. Validate significant findings before making final security conclusions.

This procedure describes a recommended operating approach rather than asserting that the application automatically executes every stage.

## 8. Reconnaissance and Information Gathering

**Primary module:** `recon/reconnaissance.py`

### 8.1 Functional Purpose

Reconnaissance establishes an initial technical understanding of an authorized target by collecting information exposed through the supported checks.

The resulting observations can provide context for later assessment activities and help explain the target characteristics recorded in the report.

### 8.2 Basic Target Enumeration

Depending on the target and the checks implemented, basic enumeration may include:

* Target hostname or supplied identifier.
* Target type.
* Associated IP address.
* Resolved IP addresses.
* Reverse DNS information, where available.

The absence of a particular value may reflect an unavailable record, a resolution failure, or an unsupported query. It should not automatically be interpreted as evidence of a security weakness.

### 8.3 Web Reconnaissance

For supported web targets, the module may inspect:

* The requested URL.
* HTTP response status.
* `robots.txt` availability or response status.
* Selected HTTP response headers.

These observations provide information about the web endpoint's externally visible behavior.

An HTTP status code, a missing resource, or an absent response header must be interpreted in context rather than treated as a confirmed vulnerability by itself.

### 8.4 DNS Enumeration

DNS enumeration gathers supported DNS information associated with the target.

The information returned depends on the implemented record queries, DNS resolution behavior, and the target's configuration.

DNS failures and incomplete responses should be distinguished from confirmed security findings.

### 8.5 Technology Fingerprinting

Technology fingerprinting examines available indicators to infer information about the technologies or server components associated with the target.

Such indicators may originate from HTTP headers or other response characteristics supported by the implementation.

Fingerprinting results are estimates unless independently corroborated. Exposed technology information does not automatically establish that a particular component is outdated or vulnerable.

### 8.6 Output Organization

The previously discussed report interface organizes reconnaissance information into the following logical sections:

* `basic`
* `web`
* `dns`
* `technology`

These labels describe the expected result organization in the shared implementation context. Their precise fields and availability must be verified against the current source code.

### 8.7 Operational Limitations

Reconnaissance results may be incomplete because of DNS configuration, network restrictions, server behavior, missing response information, or implementation limitations.

Consequently, reconnaissance should be considered an information-gathering stage rather than a comprehensive vulnerability determination.

## 9. Network Scanning and Service Exposure

**Primary directory:** `scanner/`

### 9.1 Functional Purpose

The scanning subsystem examines supported network characteristics to identify reachable hosts and observable port states.

Its results help characterize network exposure but do not, by themselves, establish the existence of a security vulnerability.

### 9.2 Host Discovery

The `scanner/host_discovery.py` module provides host-discovery functionality.

Its detection capabilities depend on the specific techniques implemented. A host that does not respond to a particular probe may still be active if traffic is filtered or the selected method is unsupported.

### 9.3 Operating-System Detection

The `scanner/os_detection.py` module provides operating-system detection functionality.

Detection accuracy depends on the available response characteristics and the implemented identification method. Where the evidence is incomplete, the result should be treated as an estimate.

### 9.4 TCP Port Scanning

The `scanner/port_scanner.py` module examines the TCP ports configured in the application.

The port list previously discussed includes common service ports such as 21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8000, and 8080. The actual list used during execution must be confirmed from the current scanner configuration.

Common service associations include:

| Port | Commonly Associated Service                                         |
| ---- | ------------------------------------------------------------------- |
| 21   | FTP                                                                 |
| 22   | SSH                                                                 |
| 25   | SMTP                                                                |
| 53   | DNS                                                                 |
| 80   | HTTP                                                                |
| 110  | POP3                                                                |
| 143  | IMAP                                                                |
| 443  | HTTPS                                                               |
| 445  | SMB                                                                 |
| 3306 | MySQL                                                               |
| 3389 | Remote Desktop Protocol                                             |
| 5432 | PostgreSQL                                                          |
| 8000 | Frequently used by web applications or development services         |
| 8080 | Frequently used by alternative HTTP services or application proxies |

Port-to-service associations are conventional rather than definitive. A service may operate on a nonstandard port, and a port's number alone cannot reliably identify the software listening on it.

### 9.5 UDP Port Scanning

The `scanner/udp_scanner.py` module provides UDP scanning functionality.

UDP does not establish connections in the same manner as TCP. Consequently, the absence of a response may be inconclusive and should be interpreted according to the scanner's implemented detection logic.

### 9.6 Result Interpretation

Port-scanning results must be interpreted in accordance with the states actually supported by the implementation.

* An **open** result indicates evidence of an accessible service or a port responding as open.
* A **closed** result indicates evidence that the port is reachable but no service is accepting connections.
* A **filtered or inconclusive** result, where supported, indicates that the scanner cannot establish the port state reliably because of filtering or insufficient responses.

An open port is not inherently vulnerable. Its security significance depends on the service, its configuration, its exposure, access controls, software version, and corroborating evidence.

### 9.7 Scanning Limitations

Results can be affected by network filtering, routing, target availability, timeouts, service behavior, and the scan method.

Scanning a limited set of ports does not establish the state of every port on the target. Likewise, an inconclusive response should not be presented as proof that a service is absent.

## 10. Vulnerability Assessment

**Primary module:** `vulnerability/assessment.py`

### 10.1 Functional Purpose

The vulnerability assessment component evaluates supported security indicators and produces observations that may warrant further investigation.

Its objective is to identify potentially relevant security weaknesses within the scope of the implemented checks, rather than to claim exhaustive detection of every vulnerability class.

### 10.2 Supported Assessment Areas

The previously discussed implementation includes checks relating to areas such as:

* HTTP security-header configuration.
* Potentially sensitive or insecure exposed services.
* Supported HTTP methods.
* TLS or HTTPS-related indicators.
* Server and technology information disclosure through response headers.

The exact checks, conditions, evidence requirements, and resulting finding fields must be confirmed against the current `assessment.py` implementation.

### 10.3 Evidence and Finding Interpretation

A technically useful finding should preserve relevant information, where available:

* The observed security condition.
* The check that produced the observation.
* Supporting evidence.
* The potential security implications.
* Validation status.
* Remediation recommendations.

The strength of a conclusion must be proportional to the evidence supporting it.

For example, a missing security header may indicate an opportunity to improve defense-in-depth, but its impact depends on the application and the control involved.

Similarly, server-banner disclosure does not independently establish that the exposed server is exploitable.

### 10.4 Validation Requirements

Certain observations require additional verification before they can be classified as confirmed vulnerabilities.

Where the implementation marks a finding as `REQUIRES_VALIDATION`, that status should be retained in subsequent analysis and reporting until adequate verification has been completed.

This distinction prevents preliminary observations from being misrepresented as established security defects.

### 10.5 Assessment Limitations

The module's coverage is constrained by the checks implemented in the source code. It should not be represented as performing comprehensive exploitation, source-code analysis, authentication testing, or other assessment activities unless those capabilities are demonstrably implemented.

## 11. OWASP Top 10:2025 Categorization

**Primary module:** `vulnerability/owasp_top10.py`

### 11.1 Overview

VulnX-VAPT uses the **OWASP Top 10:2025** framework as its intended reference for categorizing relevant web application security observations.

The OWASP Top 10 identifies important web application security risk categories and provides a common reference for discussing and organizing security findings.

The project implements automated mapping rules to associate relevant assessment observations with applicable categories. The accuracy and coverage of these mappings depend on the implemented checks and classification logic.

### 11.2 OWASP Top 10:2025 Categories

The OWASP Top 10:2025 framework contains the following categories:

| ID       | Category                               |
| -------- | -------------------------------------- |
| A01:2025 | Broken Access Control                  |
| A02:2025 | Security Misconfiguration              |
| A03:2025 | Software Supply Chain Failures         |
| A04:2025 | Cryptographic Failures                 |
| A05:2025 | Injection                              |
| A06:2025 | Insecure Design                        |
| A07:2025 | Authentication Failures                |
| A08:2025 | Software or Data Integrity Failures    |
| A09:2025 | Security Logging and Alerting Failures |
| A10:2025 | Mishandling of Exceptional Conditions  |

These categories provide the classification reference for the project's OWASP mapping functionality. A category should be reported as supported by the tool only when the corresponding definition and mapping logic are implemented.

### 11.3 Classification Process

The classification process is designed to:

1. Receive relevant observations from the vulnerability assessment component.
2. Evaluate observations using the mapping rules implemented in `vulnerability/owasp_top10.py`.
3. Associate applicable observations with supported OWASP Top 10:2025 categories.
4. Preserve relevant finding details and validation requirements.
5. Make classification results available for further analysis and reporting, where integrated.

The actual processing flow and supported category coverage are determined by the current source code.

### 11.4 Interpretation of OWASP Mappings

OWASP categorization provides context for understanding and organizing security observations. A category mapping alone does not prove that a vulnerability exists or that it can be exploited.

Each mapped finding should be evaluated using its supporting evidence, the affected component, the application context, and its validation status.

### 11.5 Mapping Limitations

Automated classification may not capture every aspect of a security finding. Some observations may relate to multiple categories, while others may not have enough evidence for reliable classification.

The mapping rules may also have limited coverage compared with the complete OWASP framework. Consequently, the presence of all ten category names in documentation does not establish that the tool automatically detects every vulnerability associated with those categories.

Manual review and validation remain important when interpreting significant findings.

### 11.6 Relationship with Risk Analysis

OWASP categorization and risk analysis serve different purposes.

OWASP mapping identifies the relevant security risk category, while risk analysis evaluates the potential severity and implications of a finding using the available evidence and implemented assessment logic.

A category assignment should not automatically determine a finding's severity or CVSS score.

### 11.7 Reporting Considerations

Where OWASP classification results are integrated into PDF report generation, the report should preserve the category identifier, category name, associated finding, and relevant validation status when those fields are available.

The report must not imply that an unsupported category mapping or unverified vulnerability has been confirmed.

## 12. Risk Analysis and Severity Assessment

**Primary directory:** `analysis/`

### 12.1 Functional Purpose

Risk Analysis interprets the available assessment findings to communicate their potential security significance.

Rather than relying exclusively on finding names or keyword matches, a defensible assessment should consider the observed condition, supporting evidence, affected component, plausible consequences, and relevant uncertainties.

The precise degree to which these factors are evaluated depends on the current risk-analysis implementation.

### 12.2 Evidence-Oriented Assessment

Where the required information is available, risk analysis should consider:

* The nature of the observed condition.
* The affected service or application component.
* The evidence supporting the finding.
* Potential confidentiality, integrity, or availability implications.
* Relevant exposure and access conditions.
* The uncertainty associated with unverified assumptions.
* Appropriate remediation or further validation.

These factors help distinguish a confirmed technical weakness from an observation whose significance remains uncertain.

### 12.3 Severity and Contextual Risk

Severity describes the technical seriousness of a vulnerability. Risk assessment may additionally consider the environment, exposure, likelihood, affected assets, and consequences.

A high or critical rating should not be assigned solely because a port is open, a response header is absent, or a finding contains a particular keyword.

Where the available evidence does not support a defensible rating, the finding should remain unrated or explicitly require further investigation.

### 12.4 Security Impact

Security impact may be considered across three principal dimensions:

* **Confidentiality:** Potential unauthorized disclosure of information.
* **Integrity:** Potential unauthorized modification of data or system behavior.
* **Availability:** Potential disruption of services or access to resources.

These dimensions describe possible consequences, not automatic outcomes. The assessment must establish a reasonable evidentiary basis before attributing a specific impact to a finding.

### 12.5 Remediation Guidance

Remediation recommendations should address the condition actually identified.

Depending on the verified issue, appropriate recommendations may include:

* Configuring security headers according to application requirements.
* Restricting unnecessary network exposure.
* Disabling services or HTTP methods that are not required.
* Reviewing TLS configuration and supported protocol settings.
* Minimizing unnecessary technology disclosure.
* Verifying software versions and applying relevant security updates.
* Conducting manual validation when the available evidence is inconclusive.

Recommendations must be adapted to the target environment and should not be interpreted as universally applicable configuration instructions.

## 13. CVSS v3.1 Assessment

### 13.1 Overview

The project includes CVSS v3.1-related functionality where supported by the available information and implemented scoring logic.

The Common Vulnerability Scoring System (CVSS) provides a standardized framework for expressing the technical severity of vulnerabilities through defined metrics.

### 13.2 Base Metrics

CVSS v3.1 Base metrics include:

| Metric              | Abbreviation | Description                                                                     |
| ------------------- | ------------ | ------------------------------------------------------------------------------- |
| Attack Vector       | AV           | The context in which exploitation is possible                                   |
| Attack Complexity   | AC           | Conditions beyond the attacker's control that affect exploitation               |
| Privileges Required | PR           | Privileges required before exploitation                                         |
| User Interaction    | UI           | Whether interaction by another user is required                                 |
| Scope               | S            | Whether the impact extends beyond the vulnerable component's security authority |
| Confidentiality     | C            | Potential effect on information confidentiality                                 |
| Integrity           | I            | Potential effect on information integrity                                       |
| Availability        | A            | Potential effect on service availability                                        |

The CVSS v3.1 Base Score ranges from 0.0 to 10.0. Its standard qualitative ratings are None, Low, Medium, High, and Critical, as defined by the CVSS v3.1 specification.

### 13.3 Evidence Requirements

A defensible score requires justified metric values. The presence of an open port, a missing response header, or a technology indicator does not automatically establish the information required for every CVSS metric.

The scoring process should avoid assigning unsupported values merely to produce a numeric result.

Where the required evidence or scoring inputs are unavailable, the result should clearly indicate that the score has not been established.

### 13.4 Severity Classification

Where a valid CVSS v3.1 score is available, the associated qualitative rating should follow the standard CVSS v3.1 thresholds.

The project should distinguish the calculated score, its qualitative rating, and any separate contextual risk assessment.

### 13.5 CVSS Versus Overall Risk

CVSS Base Score expresses technical vulnerability severity under its defined methodology. It does not independently represent every environmental, operational, or business consideration.

A CVSS score should therefore be interpreted alongside the finding's evidence, affected component, validation status, and contextual risk.

### 13.6 Unrated Findings

If the implementation reports a finding as `Unrated` or identifies its CVSS score as `Not established`, this should be interpreted as an indication that a supported rating or score has not been established.

An unavailable score must not be replaced with an arbitrary numeric value. The finding should retain its actual validation status until sufficient information becomes available.

## 14. PDF Assessment Reporting

**Primary directory:** `reports/`

### 14.1 Reporting Objective

The report-generation component consolidates available assessment information into a structured PDF intended to support technical review, security documentation, and remediation planning.

The report should communicate not only the observations made by the tool but also the evidence limitations that affect their interpretation.

### 14.2 Report Content

The previously discussed report design includes the following sections where corresponding data is available:

1. Target identification and assessment context.
2. Reconnaissance results.
3. Network and port-scanning observations.
4. Vulnerability-assessment findings.
5. OWASP category mappings.
6. Risk and severity information.
7. CVSS details where established.
8. Finding evidence and validation status.
9. Remediation recommendations.
10. Assessment limitations and concluding observations.

The final content depends on the data collected and passed to the reporting component. A report should not imply that a module executed successfully when its results were not obtained.

### 14.3 Report Identification

The previously discussed reporting design uses these labels:

**Subtitle:** Automated Vulnerability Assessment & Penetration Testing Report

**Report Type:** Authorized VAPT Baseline Assessment

The `REQUIRES_VALIDATION` status may be used to identify baseline observations that require additional verification.

These labels describe the assessment context and do not establish that every finding has been independently confirmed.

### 14.4 Filename and Storage Location

The previously discussed naming convention is:

```text
vulnx_report_<safe_target>_<timestamp>.pdf
```

Reports are intended to be saved in the user's Downloads directory according to the discussed configuration.

The final naming pattern and destination must be verified against the actual report-generation code.

### 14.5 Report Interpretation

Readers should distinguish among:

* Raw observations.
* Potential security weaknesses.
* Findings requiring validation.
* Confirmed vulnerabilities.
* Supported severity ratings.
* Established CVSS scores.

The report should preserve the distinction between unavailable information and a negative assessment result.

## 15. Validation, Error Handling, and Reliability

### 15.1 Input Validation

The validation component is located in `core/validator.py` according to the previously shared project structure.

Its purpose is to validate supported user inputs and help prevent invalid menu selections or improperly formatted targets from being processed.

Validation requirements differ between web-oriented and host-oriented operations.

### 15.2 Error Interpretation

Potential operational failures include:

* Invalid target input.
* DNS resolution errors.
* Network timeouts.
* Unreachable services.
* Incomplete responses.
* Missing assessment data.
* Dependency installation failures.
* Runtime exceptions.

These conditions should be distinguished from actual security findings.

A failed check does not necessarily mean that a service is vulnerable or unavailable. Likewise, an absent result should not be silently converted into a confirmed negative finding.

### 15.3 Result Reliability

Assessment reliability depends on the correctness of the implementation, the quality of the collected evidence, target behavior, network conditions, and the completeness of the supported checks.

Where uncertainty exists, the result should communicate that uncertainty instead of presenting an unsupported conclusion.

## 16. Testing and Verification

Before release, the application should be evaluated in a controlled environment using systems that the operator owns or is authorized to assess.

### 16.1 Syntax Verification

Run:

```bash
python -m compileall .
```

This verifies that the Python files can be compiled without syntax errors.

### 16.2 Dependency Verification

Install the declared dependencies in a clean virtual environment:

```bash
python -m pip install -r requirements.txt
```

Confirm that the declared dependencies are sufficient for the application to initialize and execute its supported operations.

### 16.3 Functional Verification

Recommended verification areas include:

* Application initialization and menu navigation.
* Input-validation behavior.
* Reconnaissance results for supported targets.
* Scanner behavior and result interpretation.
* Vulnerability finding generation.
* OWASP category mapping.
* Risk analysis when evidence is sufficient or incomplete.
* CVSS handling for supported and unsupported cases.
* PDF generation, file naming, and output location.

These checks should be performed against the behavior actually implemented in the source code.

### 16.4 Report Integrity

Generated reports should be inspected to confirm that:

* The target information is accurate.
* Findings correspond to collected observations.
* Validation statuses are preserved.
* Unavailable data is represented appropriately.
* Severity ratings are supported by the available evidence.
* CVSS scores are not fabricated.
* Recommendations correspond to the findings.
* The PDF opens successfully and is saved to the expected location.

Passing a syntax check does not establish that these functional requirements have been satisfied.

## 17. Technical Limitations

The following limitations should be considered when interpreting assessment results:

1. **Finite Assessment Coverage:** Detection is restricted to the checks implemented in the project.
2. **Network Dependency:** Connectivity, filtering, routing, and target availability may affect results.
3. **Incomplete Evidence:** Some observations do not provide enough information to establish exploitability or calculate a defensible CVSS score.
4. **Fingerprinting Uncertainty:** Technology indicators may not reliably identify exact software versions.
5. **Classification Limitations:** Automated OWASP mapping may require manual review.
6. **False Positives:** Preliminary observations may not correspond to exploitable vulnerabilities.
7. **False Negatives:** Vulnerabilities outside the implemented checks may remain undetected.
8. **Contextual Dependence:** Technical observations must be interpreted within the target's environment and configuration.
9. **Manual Verification:** Important findings may require additional investigation before they can be considered confirmed.
10. **No Exhaustiveness Guarantee:** The framework does not establish the complete absence of vulnerabilities merely because no findings were produced.

VulnX-VAPT should be treated as an assessment aid rather than a substitute for comprehensive security testing.

## 18. Security, Authorization, and Responsible Use

VulnX-VAPT is intended exclusively for authorized security assessment, defensive analysis, and controlled educational use.

Users are responsible for ensuring that they:

* Obtain explicit authorization before assessing a target.
* Operate within the approved assessment scope.
* Respect applicable laws and organizational policies.
* Avoid unnecessary disruption to target systems.
* Protect collected findings and generated reports.
* Validate significant observations before communicating them as confirmed vulnerabilities.

The ability to specify a hostname, IP address, or URL does not constitute authorization to assess the corresponding system.

## 19. Potential Future Enhancements

Potential areas for future development include:

* Expanded security-check coverage.
* Improved evidence collection and finding validation.
* More comprehensive automated testing.
* Enhanced transparency in severity and risk calculations.
* More detailed CVSS explanations.
* Improved handling of incomplete assessment results.
* Additional report customization.
* Improved remediation prioritization.
* Broader compatibility and packaging for supported operating systems.

These items represent possible future improvements and should not be interpreted as existing capabilities unless they have been implemented and verified.

## 20. Conclusion

VulnX-VAPT provides a modular foundation for conducting authorized security assessments through reconnaissance, network scanning, vulnerability checks, OWASP-based classification, risk analysis, and structured reporting.

Its principal objective is to transform collected technical observations into interpretable assessment results while maintaining a clear distinction between preliminary indicators and conclusions supported by sufficient evidence.

The practical value of the framework depends on the accuracy of its implemented checks, the quality of the evidence collected, and the appropriate interpretation of its findings. Risk classifications and CVSS scores should therefore be reported only when justified by the available information.

**VulnX-VAPT — Find the Weakness. Measure the Risk.**

---

## 21. Repository Information

**Project Repository:**
https://github.com/Himanshu-x78/VulnX-VAPT

Refer to `README.md` for the project introduction, principal capabilities, and quick-start instructions.

Refer to `requirements.txt` for the Python dependencies declared by the project.

For implementation-specific behavior, consult the corresponding source files in the repository.


