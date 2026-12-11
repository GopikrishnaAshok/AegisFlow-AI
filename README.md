# AegisFlow AI V2

**Evidence-grounded incident investigation prototype** built with Python, LangGraph, Amazon Bedrock, and AWS event-driven services.

## Overview

AegisFlow processes incident alert messages, retrieves relevant CloudWatch logs, extracts structured evidence, requests constrained findings from an Amazon Bedrock model, validates those findings against evidence, and stores an investigation report. When evidence is missing or validation fails, the workflow routes the case to human review. ServiceNow API delivery is implemented as an optional integration but is **not yet validated end to end**.

## Architecture

```text
CloudWatch alarm -> EventBridge -> SQS -> AWS Lambda
                                       |
                                       v
                            DynamoDB event claim
                                       |
                                       v
                              CloudWatch Logs
                                       |
                                       v
                        Evidence extraction + catalog
                                       |
                                       v
                         LangGraph -> Amazon Bedrock
                                       |
                                       v
                           Structured validation
                             /             \
                       Validated         Not validated
                          |                   |
                       S3 report          S3 report
                          |                   |
                  Optional ServiceNow     SNS human review
                  delivery (experimental)
```

## Implemented components

- **LangGraph investigation:** evidence processing, Bedrock Converse calls, structured findings validation, bounded retry routing, validated reports, and human-review outcomes.
- **AWS Lambda handler:** processes SQS records, claims event IDs in DynamoDB, reads CloudWatch log evidence, invokes the investigation graph, stores reports in S3, and records processing status.
- **Safety controls:** evidence allowlisting, structured output validation, no automated remediation or incident closure, approved alarm-to-log-group mapping, and human-review notifications through SNS.
- **ServiceNow client:** correlation lookup and incident creation/update request paths, gated behind `SERVICENOW_ENABLED`. The API integration is experimental and should remain disabled until its field permissions and end-to-end behavior are verified.

## Repository layout

```text
agent.py                    # LangGraph investigation and Bedrock prompt/validation
lambda_function.py          # SQS-triggered AWS Lambda orchestration
incident_delivery.py        # ServiceNow API client and delivery gating
requirements.txt            # Python dependencies
test_final_workflow.py      # Local workflow tests
tools/
  __init__.py
  evidence_extractor.py     # CloudWatch log evidence extraction
  structured_findings.py    # Evidence catalog, findings validation, reporting
```

## Local setup

1. Use a supported Python version and create a virtual environment.
2. Install dependencies: `python -m pip install -r requirements.txt`.
3. Run tests: `python -m unittest test_final_workflow -v`.

The AWS Lambda entry point requires AWS credentials/permissions and environment configuration. Importing `lambda_function.py` requires `EVENT_TABLE` and `REPORT_BUCKET` to be set. **Do not use production credentials for local testing.**

## Configuration reference

| Variable | Purpose |
| --- | --- |
| `AWS_REGION` | AWS region; code defaults to `ap-southeast-2` |
| `EVENT_TABLE` | DynamoDB table for event claims/status |
| `REPORT_BUCKET` | S3 bucket for investigation reports |
| `APP_LOG_GROUP` | Default log group for direct test events |
| `APPROVED_ALARM_LOG_GROUPS` | JSON mapping of approved alarm names to CloudWatch log groups |
| `BEDROCK_MODEL_ID` | Bedrock model identifier |
| `AEGISFLOW_MAX_AI_RETRIES` | Maximum graph-level validation retries; default `1` |
| `AEGISFLOW_REVIEW_SNS_TOPIC_ARN` | SNS topic for human-review notifications |
| `SERVICENOW_ENABLED` | Optional ServiceNow delivery switch; keep `false` while unverified |
| `SERVICENOW_INSTANCE_URL` | HTTPS ServiceNow instance origin |
| `SERVICENOW_USERNAME` | Dedicated integration username |
| `SERVICENOW_PASSWORD` | Integration credential supplied securely at runtime |

**Never commit credentials, local `.env` files, account-specific identifiers, or private incident logs.**

## Current validation status and limitations

- Local tests are included; run them in your environment before publishing test results.
- ServiceNow GET was successfully tested against a permitted test incident. A POST created an incident but did not persist several requested text/correlation fields; PATCH did not persist a requested text update. Therefore **ServiceNow automated delivery is not production-ready**.
- The current ServiceNow delivery module still contains a PATCH path. Disable ServiceNow delivery until it is reviewed and reconciled with the intended create-only scope.
- The code generates correlation IDs beginning `AEGISFLOW-` (uppercase), while an earlier ServiceNow read ACL was configured with a lowercase `aegisflow-` prefix. This mismatch must be corrected before end-to-end delivery.
- Graph validation retries may invoke Bedrock more than once; monitor usage and costs.
- DynamoDB claims prevent repeated processing of the same event ID, but manual reconciliation is needed for uncertain downstream delivery outcomes.

## Scope

AegisFlow is an incident **investigation and reporting** system. It does not automatically remediate, resolve, or close incidents. Human operators retain operational control.
