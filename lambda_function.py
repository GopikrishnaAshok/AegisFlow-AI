
"""SQS Lambda entry point for AegisFlow AI.

Fail closed after claiming an incident.
Never automatically retry potentially billed inference.
"""

import hashlib
import json
import os
from datetime import datetime, timezone, timedelta

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from incident_delivery import ServiceNow, validated, correlation_id, review_message
from agent import build_graph
from tools.evidence_extractor import extract_evidence


REGION = os.getenv("AWS_REGION", "ap-southeast-2")
TABLE = os.environ["EVENT_TABLE"]
BUCKET = os.environ["REPORT_BUCKET"]
LOG_GROUP = os.getenv(
    "APP_LOG_GROUP",
    "/aegisflow/poc/payment-api",
)

DDB = boto3.client("dynamodb", region_name=REGION)
S3 = boto3.client("s3", region_name=REGION)
LOGS = boto3.client("logs", region_name=REGION)
SNS = boto3.client("sns", region_name=REGION)

BEDROCK = boto3.client(
    "bedrock-runtime",
    region_name=REGION,
    config=Config(
        retries={"total_max_attempts": 1},
        connect_timeout=5,
        read_timeout=45,
    ),
)


def log_event(event_id, status, **details):
    """Emit structured, non-sensitive diagnostic fields."""
    record = {
        "event_id": event_id,
        "status": status,
    }
    record.update(details)
    print(json.dumps(record, default=str))


def error_details(exc):
    """Return safe diagnostic metadata without request payloads."""
    details = {
        "error_type": type(exc).__name__,
    }

    if isinstance(exc, ClientError):
        response = exc.response or {}
        error = response.get("Error", {})
        metadata = response.get("ResponseMetadata", {})

        details["aws_error_code"] = error.get(
            "Code", "Unknown"
        )

        details["aws_operation"] = getattr(
            exc, "operation_name", "Unknown"
        )

        if metadata.get("RequestId"):
            details["aws_request_id"] = metadata["RequestId"]

        # Deliberately omit the service error message:
        # it can contain resource names or request details.

    return details


def parse_alert(body):
    payload = json.loads(body)

    if not isinstance(payload, dict):
        raise ValueError("Alert must be an object")

    detail = payload.get("detail", {})

    if not isinstance(detail, dict):
        detail = {}

    event_id = (
        payload.get("id")
        or payload.get("event_id")
    )

    if (
        not isinstance(event_id, str)
        or not event_id
        or len(event_id) > 200
    ):
        raise ValueError(
            "Alert requires a valid id/event_id"
        )

    description = str(
        payload.get("description")
        or detail.get("alarmName")
        or detail.get("alarm-name")
        or "CloudWatch alarm"
    )[:500]

    return event_id, description, payload


def claim(event_id):
    try:
        DDB.put_item(
            TableName=TABLE,
            Item={
                "event_id": {"S": event_id},
                "status": {"S": "CLAIMED"},
                "created_at": {
                    "S": datetime.now(
                        timezone.utc
                    ).isoformat()
                },
            },
            ConditionExpression=(
                "attribute_not_exists(event_id)"
            ),
        )
        return True

    except ClientError as exc:
        code = exc.response.get(
            "Error", {}
        ).get("Code")

        if code == "ConditionalCheckFailedException":
            return False

        raise


def set_status(event_id, status):
    DDB.update_item(
        TableName=TABLE,
        Key={
            "event_id": {"S": event_id}
        },
        UpdateExpression="SET #s = :s",
        ExpressionAttributeNames={
            "#s": "status"
        },
        ExpressionAttributeValues={
            ":s": {"S": status}
        },
    )


def resolve_log_group(payload):
    """Select a CloudWatch log group from a trusted, deployment-owned allowlist.

    APPROVED_ALARM_LOG_GROUPS is a JSON object mapping exact CloudWatch alarm
    names to exact log group names. An unmatched alarm is rejected before a
    potentially chargeable inference request. Legacy manual test events can
    use APP_LOG_GROUP only when no alarm name is supplied.
    """
    raw = os.getenv("APPROVED_ALARM_LOG_GROUPS", "{}")
    try:
        mapping = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid approved alarm mapping configuration") from exc
    if not isinstance(mapping, dict) or any(
        not isinstance(k, str) or not k or not isinstance(v, str) or not v
        for k, v in mapping.items()
    ):
        raise ValueError("Invalid approved alarm mapping configuration")

    detail = payload.get("detail") or {}
    if not isinstance(detail, dict):
        raise ValueError("Invalid CloudWatch alarm detail")
    alarm_name = detail.get("alarmName") or detail.get("alarm-name")
    is_cloudwatch_alarm = (
        payload.get("source") == "aws.cloudwatch"
        or payload.get("detail-type") == "CloudWatch Alarm State Change"
    )
    if is_cloudwatch_alarm and not alarm_name:
        raise ValueError("CloudWatch alarm missing alarm name")
    if alarm_name:
        if alarm_name not in mapping:
            raise ValueError("CloudWatch alarm is not approved")
        return mapping[alarm_name]
    # Compatibility for deliberate direct-invoke test events only.
    return LOG_GROUP


def fetch_logs(payload):
    """Retrieve evidence from a deployment-approved CloudWatch log group."""
    log_group = resolve_log_group(payload)
    timestamp = payload.get("time")
    try:
        if isinstance(timestamp, str):
            moment = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        else:
            moment = datetime.now(timezone.utc)
        if moment.tzinfo is None:
            raise ValueError("Timestamp must include timezone")
    except ValueError as exc:
        raise ValueError("Invalid event timestamp") from exc
    start = int((moment - timedelta(minutes=10)).timestamp() * 1000)
    end = int((moment + timedelta(minutes=5)).timestamp() * 1000)
    messages = []
    token = None
    for _ in range(5):
        params = {"logGroupName": log_group, "startTime": start,
                  "endTime": end, "limit": 100}
        if token:
            params["nextToken"] = token
        page = LOGS.filter_log_events(**params)
        messages.extend(item["message"] for item in page.get("events", []))
        new_token = page.get("nextToken")
        if not new_token or new_token == token:
            return "\n".join(messages), True
        token = new_token
    return "\n".join(messages), False


def save_report(
    event_id,
    description,
    result,
    complete,
):
    key = (
        "assessments/"
        + hashlib.sha256(
            event_id.encode()
        ).hexdigest()
        + ".json"
    )

    document = {
        "event_id": event_id,
        "description": description,
        "status": result["final_status"],
        "analysis": result["analysis"],
        "validation": result["validation"],
        "catalog": result["catalog"],
        "retrieval_complete": complete,
        "model_attempted": result.get(
            "model_attempted", False
        ),
    }

    if result.get("model_error"):
        document["model_error"] = result["model_error"]

    S3.put_object(
        Bucket=BUCKET,
        Key=key,
        Body=json.dumps(document).encode("utf-8"),
        ContentType="application/json",
    )

    return key


def deliver_or_alert(event_id, description, payload, result, complete, report_key):
    """Perform side effects only after a durable validated report exists.

    Failed/uncertain writes are marked for reconciliation, never blindly retried.
    """
    if validated(result, complete):
        if os.getenv("SERVICENOW_ENABLED", "false").lower() != "true":
            return "VALIDATED_DELIVERY_DISABLED"
        client = ServiceNow(
            os.environ["SERVICENOW_INSTANCE_URL"],
            os.environ["SERVICENOW_USERNAME"],
            os.environ["SERVICENOW_PASSWORD"],
        )
        response = client.deliver(correlation_id(payload, description), description, result)
        if response["outcome"] == "HUMAN_REVIEW_CLOSED_INCIDENT":
            notify_review(event_id, description, "Matching incident is inactive or closed", report_key)
        return response["outcome"]
    notify_review(event_id, description, result.get("validation", {}).get("issues", ["Evidence gate failed"]), report_key)
    return "HUMAN_REVIEW_REQUIRED"


def notify_review(event_id, description, reason, report_key):
    topic = os.getenv("AEGISFLOW_REVIEW_SNS_TOPIC_ARN")
    if not topic:
        raise ValueError("Review SNS topic is required; cannot silently drop human review")
    SNS.publish(TopicArn=topic, Subject="AegisFlow: human investigation review required",
                Message=review_message(event_id, description, reason, report_key))


def handle_record(record):
    event_id, description, payload = parse_alert(
        record["body"]
    )

    # The claim must happen before any inference.
    if not claim(event_id):
        log_event(
            event_id,
            "DUPLICATE_OR_PREVIOUSLY_CLAIMED",
        )
        return

    stage = "FETCH_LOGS"
    inference_started = False

    try:
        log_event(
            event_id,
            "PROCESSING",
            stage=stage,
        )

        logs, complete = fetch_logs(payload)

        log_event(
            event_id,
            "EVIDENCE_RETRIEVED",
            retrieval_complete=complete,
            log_count=len(logs.splitlines()),
        )

        if not complete or not logs.strip():
            result = {
                "final_status": "HUMAN_REVIEW_REQUIRED",
                "analysis": (
                    "No complete application-log "
                    "evidence was available."
                ),
                "validation": {
                    "passed": False,
                    "issues": [
                        "Log retrieval incomplete or empty"
                    ],
                },
                "catalog": {},
                "model_attempted": False,
            }

        else:
            stage = "EXTRACT_EVIDENCE"
            evidence = extract_evidence(logs)

            from tools.structured_findings import build_evidence_catalog
            supported = bool(build_evidence_catalog(evidence))

            if not supported:
                result = {
                    "final_status": "HUMAN_REVIEW_REQUIRED",
                    "analysis": (
                        "No supported incident evidence found."
                    ),
                    "validation": {
                        "passed": False,
                        "issues": [
                            "No supported incident evidence"
                        ],
                    },
                    "catalog": {},
                    "model_attempted": False,
                }

            else:
                stage = "MARK_INFERENCE_STARTED"

                # Persist the marker before the paid request.
                set_status(
                    event_id,
                    "INFERENCE_STARTED",
                )

                # This indicates inference may be attempted,
                # not that AWS necessarily billed a request.
                inference_started = True

                stage = "BEDROCK_INVESTIGATION"

                log_event(
                    event_id,
                    "INFERENCE_REQUEST_STARTING",
                )

                result = build_graph(BEDROCK).invoke({
                    "incident_id": event_id,
                    "description": description,
                    "evidence": evidence,
                })

                log_event(
                    event_id,
                    "INFERENCE_WORKFLOW_COMPLETED",
                    final_status=result["final_status"],
                    validation_passed=result[
                        "validation"
                    ]["passed"],
                )

        stage = "SAVE_REPORT"

        key = save_report(
            event_id,
            description,
            result,
            complete,
        )

        stage = "DELIVER_OR_ALERT"
        outcome = deliver_or_alert(event_id, description, payload, result, complete, key)

        stage = "SET_FINAL_STATUS"
        set_status(event_id, outcome)

        log_event(
            event_id,
            outcome,
            report_key=key,
        )

    except Exception as exc:
        diagnostics = error_details(exc)

        log_event(
            event_id,
            "FAILED_REQUIRES_RECONCILIATION",
            stage=stage,
            inference_may_have_started=inference_started,
            **diagnostics,
        )

        # Preserve fail-closed behavior.
        # Never automatically replay an uncertain inference.
        try:
            set_status(
                event_id,
                "FAILED_REQUIRES_RECONCILIATION",
            )
        except Exception as status_exc:
            log_event(
                event_id,
                "STATUS_UPDATE_FAILED",
                **error_details(status_exc),
            )

        # Do not re-raise after a successful claim.
        # SQS retries could cause unwanted processing.


def lambda_handler(event, context):
    failures = []

    for record in event.get("Records", []):
        try:
            handle_record(record)

        except Exception as exc:
            log_event(
                "UNCLAIMED",
                "PRECLAIM_FAILURE",
                **error_details(exc),
            )

            failures.append({
                "itemIdentifier": record["messageId"]
            })

    return {
        "batchItemFailures": failures
    }
