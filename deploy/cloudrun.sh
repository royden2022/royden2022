#!/usr/bin/env bash
# Deploy RHR SECURITY PLUS to Google Cloud Run.
#
# Run this in Google Cloud Shell (https://shell.cloud.google.com), from the repository folder:
#   git clone https://github.com/royden2022/royden2022.git && cd royden2022
#   git checkout main            # or the branch you want to deploy
#   bash deploy/cloudrun.sh
#
# Settings can be overridden: PROJECT_ID=my-project REGION=asia-southeast1 bash deploy/cloudrun.sh
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null)}"
REGION="${REGION:-asia-southeast1}"            # Singapore: the closest Cloud Run region to the Philippines
SERVICE="${SERVICE:-rhr-security-plus}"
BUCKET="${BUCKET:-${PROJECT_ID}-rhr-security-plus-data}"
SA_NAME="${SA_NAME:-rhr-security-plus}"
GEMINI_MODEL="${GEMINI_MODEL:-gemini-2.5-flash}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "No Google Cloud project selected. Run: gcloud config set project YOUR_PROJECT_ID" >&2
  exit 1
fi
SA="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "Project: ${PROJECT_ID}   Region: ${REGION}   Service: ${SERVICE}"
read -rp "Administrator email for the app [admin@rhr.local]: " ADMIN_EMAIL
ADMIN_EMAIL="${ADMIN_EMAIL:-admin@rhr.local}"

echo "==> Enabling APIs (first run takes a minute)"
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  secretmanager.googleapis.com storage.googleapis.com --project "${PROJECT_ID}"

echo "==> Service account"
gcloud iam service-accounts describe "${SA}" --project "${PROJECT_ID}" >/dev/null 2>&1 ||
  gcloud iam service-accounts create "${SA_NAME}" --display-name "RHR SECURITY PLUS" --project "${PROJECT_ID}"

echo "==> Private bucket for database backups: gs://${BUCKET}"
gcloud storage buckets describe "gs://${BUCKET}" --project "${PROJECT_ID}" >/dev/null 2>&1 ||
  gcloud storage buckets create "gs://${BUCKET}" --project "${PROJECT_ID}" --location "${REGION}" \
    --uniform-bucket-level-access --public-access-prevention
gcloud storage buckets add-iam-policy-binding "gs://${BUCKET}" \
  --member "serviceAccount:${SA}" --role roles/storage.objectAdmin >/dev/null

# Check a Gemini key and model before storing them; offer the available models if the default is gone.
check_gemini() { # key
  local key="$1" code
  code="$(curl -s -o /tmp/rhr-gemini.json -w '%{http_code}' -H "x-goog-api-key: ${key}" \
    "https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}")"
  if [[ "${code}" == "200" ]]; then echo "    Gemini key works; model ${GEMINI_MODEL} is available."; return 0; fi
  if [[ "${code}" == "400" || "${code}" == "401" || "${code}" == "403" ]]; then
    echo "    That Gemini key was rejected (HTTP ${code}). Create one at https://aistudio.google.com/apikey" >&2; return 1
  fi
  echo "    Model ${GEMINI_MODEL} is not available (HTTP ${code}). Models this key can use:"
  curl -s -H "x-goog-api-key: ${key}" "https://generativelanguage.googleapis.com/v1beta/models?pageSize=200" |
    python3 -c 'import sys,json; [print("     ", m["name"].split("/")[1]) for m in json.load(sys.stdin).get("models",[]) if "generateContent" in m.get("supportedGenerationMethods",[]) and "flash" in m["name"]]'
  read -rp "    Model to use: " GEMINI_MODEL
  [[ -n "${GEMINI_MODEL}" ]] && check_gemini "${key}"
}

# Secrets are typed in hidden and stored in Secret Manager, never in files or the repository.
secret() { # name prompt required [validator]
  local name="$1" prompt="$2" required="$3" validate="${4:-}" value
  if ! gcloud secrets describe "${name}" --project "${PROJECT_ID}" >/dev/null 2>&1; then
    read -rsp "${prompt}: " value; echo
    if [[ -z "${value}" ]]; then
      [[ "${required}" == "yes" ]] && { echo "A value is required." >&2; exit 1; }
      return 1
    fi
    if [[ -n "${validate}" ]] && ! "${validate}" "${value}"; then exit 1; fi
    printf '%s' "${value}" | gcloud secrets create "${name}" --data-file=- --replication-policy automatic --project "${PROJECT_ID}" >/dev/null
  fi
  gcloud secrets add-iam-policy-binding "${name}" --member "serviceAccount:${SA}" \
    --role roles/secretmanager.secretAccessor --project "${PROJECT_ID}" >/dev/null
}

echo "==> Secrets"
secret rhr-admin-password "First administrator password (12+ chars, mixed case, digit or symbol)" yes
SECRETS="RHR_ADMIN_PASSWORD=rhr-admin-password:latest"
if secret rhr-gemini-api-key "Gemini API key from https://aistudio.google.com/apikey (Enter to skip the AI tutor)" no check_gemini; then
  SECRETS="${SECRETS},GEMINI_API_KEY=rhr-gemini-api-key:latest"
else
  echo "    Skipping the AI tutor (no Gemini key). Re-run this script later to add one."
fi

echo "==> Building and deploying (about 3-5 minutes)"
# --max-instances 1: the app uses one SQLite database, so only one instance may run at a time.
gcloud run deploy "${SERVICE}" \
  --project "${PROJECT_ID}" --region "${REGION}" --source . \
  --service-account "${SA}" \
  --allow-unauthenticated \
  --max-instances 1 --min-instances 0 \
  --cpu 1 --memory 512Mi --timeout 60 \
  --set-env-vars "RHR_GCS_BUCKET=${BUCKET},RHR_ADMIN_EMAIL=${ADMIN_EMAIL},RHR_SEED_DEMO=true,GEMINI_MODEL=${GEMINI_MODEL}" \
  --set-secrets "${SECRETS}"

URL="$(gcloud run services describe "${SERVICE}" --project "${PROJECT_ID}" --region "${REGION}" --format 'value(status.url)')"
echo
echo "RHR SECURITY PLUS is live at: ${URL}"
echo "Sign in as ${ADMIN_EMAIL} with the administrator password you entered; you'll be asked to change it."
echo "Tip: on training days keep one instance warm so the first page loads instantly:"
echo "  gcloud run services update ${SERVICE} --region ${REGION} --min-instances 1   (set back to 0 afterwards)"
