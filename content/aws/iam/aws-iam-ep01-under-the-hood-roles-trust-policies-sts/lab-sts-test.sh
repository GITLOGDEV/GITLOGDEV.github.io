#!/usr/bin/env bash
# Hands-on lab for AWS IAM EP01: Roles, Trust Policies & STS AssumeRole
# Usage:
#   ./lab-sts-test.sh           # Run end-to-end AssumeRole + STS env var test
#   ./lab-sts-test.sh --cleanup # Remove test user, keys, and role
set -euo pipefail

USER_NAME="dev-test"
ROLE_NAME="AppBackendRole"
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

if [[ "${1:-}" == "--cleanup" ]]; then
  echo "Cleaning up lab resources in account ${ACCOUNT_ID}..."
  aws iam detach-role-policy --role-name "$ROLE_NAME" --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess || true
  aws iam delete-role --role-name "$ROLE_NAME" || true
  for key_id in $(aws iam list-access-keys --user-name "$USER_NAME" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null || true); do
    aws iam delete-access-key --user-name "$USER_NAME" --access-key-id "$key_id"
  done
  aws iam delete-user --user-name "$USER_NAME" || true
  echo "Cleanup complete."
  exit 0
fi

echo "=== 1. Create IAM user (${USER_NAME}) with zero permissions ==="
aws iam create-user --user-name "$USER_NAME" >/dev/null
KEY_JSON=$(aws iam create-access-key --user-name "$USER_NAME")
DEV_AK=$(echo "$KEY_JSON" | python3 -c "import sys,json; print(json.load(sys.stdin)['AccessKey']['AccessKeyId'])")
DEV_SK=$(echo "$KEY_JSON" | python3 -c "import sys,json; print(json.load(sys.stdin)['AccessKey']['SecretAccessKey'])")

echo "Waiting 10s for IAM eventual consistency..."
sleep 10

echo "=== 2. Create IAM role (${ROLE_NAME}) trusting ${USER_NAME} ==="
TRUST_POLICY=$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::${ACCOUNT_ID}:user/${USER_NAME}"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
)
aws iam create-role --role-name "$ROLE_NAME" --assume-role-policy-document "$TRUST_POLICY" >/dev/null
aws iam attach-role-policy --role-name "$ROLE_NAME" --policy-arn arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess

echo "=== 3. Verify ${USER_NAME} directly fails s3:ListAllMyBuckets ==="
if AWS_ACCESS_KEY_ID="$DEV_AK" AWS_SECRET_ACCESS_KEY="$DEV_SK" aws s3 ls 2>&1; then
  echo "Unexpected: dev-test should not have S3 access"
else
  echo "Confirmed: dev-test got AccessDenied as expected."
fi

echo "=== 4. Assume ${ROLE_NAME} as ${USER_NAME} and get STS ASIA... credentials ==="
CREDS=$(AWS_ACCESS_KEY_ID="$DEV_AK" AWS_SECRET_ACCESS_KEY="$DEV_SK" \
  aws sts assume-role \
    --role-arn "arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}" \
    --role-session-name "ep01-lab")

export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['Credentials']['AccessKeyId'])")
export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['Credentials']['SecretAccessKey'])")
export AWS_SESSION_TOKEN=$(echo "$CREDS" | python3 -c "import sys,json; print(json.load(sys.stdin)['Credentials']['SessionToken'])")

echo "=== 5. Verify assumed-role identity & S3 access via STS env vars ==="
aws sts get-caller-identity
aws s3 ls

echo "Done! Run './lab-sts-test.sh --cleanup' to remove test resources."
