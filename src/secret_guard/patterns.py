"""Provider patterns. (id, description, regex). Group 1, when present, is the secret itself.

Sources: provider docs on token formats. Kept specific on purpose: a pattern
that fires on every random string gets the hook uninstalled.
"""

from __future__ import annotations

import re

_P = [
    # cloud
    ("aws-access-key-id", "AWS access key ID", r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
    ("aws-secret-access-key", "AWS secret access key", r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"]?[:=]\s*['\"]?([A-Za-z0-9/+=]{40})\b"),
    ("aws-session-token", "AWS session token", r"(?i)aws.?session.?token\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{100,})"),
    ("gcp-api-key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
    ("gcp-service-account", "Google service account JSON", r"\"type\"\s*:\s*\"service_account\""),
    ("gcp-oauth-secret", "Google OAuth client secret", r"\b(GOCSPX-[A-Za-z0-9_\-]{28})\b"),
    ("azure-storage-key", "Azure storage account key", r"AccountKey=([A-Za-z0-9+/]{86}==)"),
    ("azure-sas-token", "Azure SAS token", r"[?&]sig=([A-Za-z0-9%]{43,}%3D)"),
    ("azure-client-secret", "Azure AD client secret", r"\b([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})\b"),
    ("digitalocean-token", "DigitalOcean token", r"\b(do[opr]_v1_[a-f0-9]{64})\b"),
    ("linode-token", "Linode token", r"(?i)linode.{0,20}[:=]\s*['\"]?([a-f0-9]{64})\b"),
    ("heroku-api-key", "Heroku API key", r"(?i)heroku.{0,20}[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
    ("alibaba-access-key", "Alibaba Cloud AccessKey ID", r"\b(LTAI[A-Za-z0-9]{12,20})\b"),
    ("ibm-cloud-key", "IBM Cloud API key", r"(?i)ibm.{0,20}api.?key.{0,5}[:=]\s*['\"]?([A-Za-z0-9_\-]{44})"),
    ("cloudflare-api-token", "Cloudflare API token", r"(?i)cloudflare.{0,20}[:=]\s*['\"]?([A-Za-z0-9_\-]{40})\b"),
    ("cloudflare-origin-ca", "Cloudflare origin CA key", r"\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})\b"),
    ("fly-token", "Fly.io token", r"\b(fo1_[A-Za-z0-9_\-]{43})\b"),
    ("vercel-token", "Vercel token", r"(?i)vercel.{0,20}[:=]\s*['\"]?([A-Za-z0-9]{24})\b"),
    ("netlify-token", "Netlify token", r"(?i)netlify.{0,20}[:=]\s*['\"]?([A-Za-z0-9_\-]{40,46})\b"),
    ("supabase-service-key", "Supabase service role key", r"\b(sbp_[a-f0-9]{40})\b"),
    ("render-api-key", "Render API key", r"\b(rnd_[A-Za-z0-9]{32})\b"),
    ("railway-token", "Railway token", r"(?i)railway.{0,20}token.{0,5}[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f-]{27})"),
    # code hosting and CI
    ("github-pat", "GitHub personal access token", r"\b(ghp_[A-Za-z0-9]{36})\b"),
    ("github-fine-grained", "GitHub fine-grained token", r"\b(github_pat_[A-Za-z0-9_]{82})\b"),
    ("github-oauth", "GitHub OAuth token", r"\b(gho_[A-Za-z0-9]{36})\b"),
    ("github-app-token", "GitHub app token", r"\b((?:ghu|ghs)_[A-Za-z0-9]{36})\b"),
    ("github-refresh", "GitHub refresh token", r"\b(ghr_[A-Za-z0-9]{36,76})\b"),
    ("gitlab-pat", "GitLab personal access token", r"\b(glpat-[A-Za-z0-9_\-]{20})\b"),
    ("gitlab-runner", "GitLab runner token", r"\b(glrt-[A-Za-z0-9_\-]{20})\b"),
    ("gitlab-pipeline", "GitLab pipeline trigger token", r"\b(glptt-[a-f0-9]{40})\b"),
    ("bitbucket-app-password", "Bitbucket app password", r"\b(ATBB[A-Za-z0-9_=.\-]{32})\b"),
    ("circleci-token", "CircleCI token", r"(?i)circle.{0,20}[:=]\s*['\"]?([a-f0-9]{40})\b"),
    ("travis-token", "Travis CI token", r"(?i)travis.{0,20}token.{0,5}[:=]\s*['\"]?([A-Za-z0-9_\-]{22})\b"),
    ("npm-token", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b"),
    ("npmrc-auth", "npm auth in .npmrc", r"_authToken\s*=\s*([A-Za-z0-9_\-]{20,})"),
    ("pypi-token", "PyPI upload token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})"),
    ("rubygems-key", "RubyGems API key", r"\b(rubygems_[a-f0-9]{48})\b"),
    ("nuget-key", "NuGet API key", r"\b(oy2[a-z0-9]{43})\b"),
    ("docker-hub-pat", "Docker Hub token", r"\b(dckr_pat_[A-Za-z0-9_\-]{27})\b"),
    ("terraform-cloud-token", "Terraform Cloud token", r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70})\b"),
    ("vault-token", "HashiCorp Vault token", r"\b(hvs\.[A-Za-z0-9_\-]{24,})\b"),
    ("pulumi-token", "Pulumi access token", r"\b(pul-[a-f0-9]{40})\b"),
    ("sonarqube-token", "SonarQube token", r"\b(squ_[a-f0-9]{40})\b"),
    ("snyk-token", "Snyk token", r"(?i)snyk.{0,20}[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
    ("codecov-token", "Codecov token", r"(?i)codecov.{0,20}[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f-]{27})"),
    # AI providers
    ("openai-key", "OpenAI API key", r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b"),
    ("openai-key-new", "OpenAI project key", r"\b(sk-proj-[A-Za-z0-9_\-]{80,})\b"),
    ("anthropic-key", "Anthropic API key", r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})\b"),
    ("google-gemini-key", "Gemini API key", r"(?i)gemini.{0,20}[:=]\s*['\"]?(AIza[0-9A-Za-z_\-]{35})"),
    ("huggingface-token", "Hugging Face token", r"\b(hf_[A-Za-z]{34})\b"),
    ("cohere-key", "Cohere API key", r"(?i)cohere.{0,20}[:=]\s*['\"]?([A-Za-z0-9]{40})\b"),
    ("groq-key", "Groq API key", r"\b(gsk_[A-Za-z0-9]{52})\b"),
    ("replicate-token", "Replicate token", r"\b(r8_[A-Za-z0-9]{37})\b"),
    ("perplexity-key", "Perplexity API key", r"\b(pplx-[A-Za-z0-9]{48})\b"),
    ("mistral-key", "Mistral API key", r"(?i)mistral.{0,20}[:=]\s*['\"]?([A-Za-z0-9]{32})\b"),
    ("deepseek-key", "DeepSeek API key", r"(?i)deepseek.{0,20}[:=]\s*['\"]?(sk-[a-f0-9]{32})\b"),
    ("openrouter-key", "OpenRouter key", r"\b(sk-or-v1-[a-f0-9]{64})\b"),
    ("langsmith-key", "LangSmith key", r"\b(lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10})\b"),
    ("pinecone-key", "Pinecone API key", r"\b(pcsk_[A-Za-z0-9_]{60,})\b"),
    # payments
    ("stripe-secret", "Stripe secret key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,99})\b"),
    ("stripe-test", "Stripe test secret key", r"\b(sk_test_[A-Za-z0-9]{24,99})\b"),
    ("stripe-webhook", "Stripe webhook secret", r"\b(whsec_[A-Za-z0-9]{32,})\b"),
    ("paypal-braintree", "PayPal Braintree token", r"\b(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})\b"),
    ("square-token", "Square access token", r"\b(EAAA[A-Za-z0-9_\-]{60})\b"),
    ("square-oauth", "Square OAuth secret", r"\b(sq0csp-[A-Za-z0-9_\-]{43})\b"),
    ("razorpay-key", "Razorpay key", r"\b(rzp_live_[A-Za-z0-9]{14})\b"),
    ("paystack-key", "Paystack secret key", r"\b(sk_live_[a-f0-9]{40})\b"),
    ("flutterwave-key", "Flutterwave secret key", r"\b(FLWSECK-[a-f0-9]{32}-X)\b"),
    ("shopify-token", "Shopify access token", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
    ("coinbase-key", "Coinbase key", r"(?i)coinbase.{0,20}[:=]\s*['\"]?([A-Za-z0-9]{16,64})\b"),
    ("jazzcash-secret", "JazzCash integrity salt", r"(?i)(?:jazzcash|integrity).?salt\s*[:=]\s*['\"]?([A-Za-z0-9]{10,})"),
    ("easypaisa-key", "Easypaisa hash key", r"(?i)easypaisa.{0,20}(?:hash|secret).{0,5}[:=]\s*['\"]?([A-Za-z0-9]{16,})"),
    # messaging and email
    ("slack-token", "Slack token", r"\b(xox[baprs]-[0-9A-Za-z\-]{10,72})\b"),
    ("slack-webhook", "Slack webhook URL", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{24})"),
    ("slack-app-token", "Slack app-level token", r"\b(xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{64})\b"),
    ("discord-webhook", "Discord webhook URL", r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,})"),
    ("discord-bot-token", "Discord bot token", r"\b([MNO][A-Za-z\d]{23,25}\.[\w\-]{6}\.[\w\-]{27,38})\b"),
    ("telegram-bot-token", "Telegram bot token", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b"),
    ("twilio-key", "Twilio API key", r"\b(SK[0-9a-fA-F]{32})\b"),
    ("twilio-account", "Twilio auth token", r"(?i)twilio.{0,20}(?:auth|token).{0,5}[:=]\s*['\"]?([a-f0-9]{32})\b"),
    ("sendgrid-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"),
    ("mailgun-key", "Mailgun API key", r"\b(key-[0-9a-f]{32})\b"),
    ("mailchimp-key", "Mailchimp API key", r"\b([0-9a-f]{32}-us\d{1,2})\b"),
    ("postmark-token", "Postmark server token", r"(?i)postmark.{0,20}[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
    ("brevo-key", "Brevo (Sendinblue) key", r"\b(xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b"),
    ("resend-key", "Resend API key", r"\b(re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})\b"),
    ("microsoft-teams-webhook", "Teams webhook URL", r"(https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@\-/]{60,})"),
    # databases and infra
    ("db-url-password", "Database URL with password", r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@'\"]+:([^\s@'\"/]{3,})@[^\s'\"]+)"),
    ("mongodb-atlas", "MongoDB Atlas API key", r"(?i)atlas.{0,20}private.?key.{0,5}[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f-]{27})"),
    ("planetscale-token", "PlanetScale token", r"\b(pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_\-=.]{32,64})\b"),
    ("databricks-token", "Databricks token", r"\b(dapi[a-f0-9]{32})\b"),
    ("snowflake-password", "Snowflake password", r"(?i)snowflake.{0,30}password\s*[:=]\s*['\"]([^'\"]{6,})"),
    ("elastic-api-key", "Elastic API key", r"(?i)elastic.{0,20}api.?key.{0,5}[:=]\s*['\"]?([A-Za-z0-9_\-=]{40,})"),
    ("grafana-token", "Grafana service token", r"\b(glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})\b"),
    ("grafana-cloud", "Grafana Cloud token", r"\b(glc_[A-Za-z0-9+/]{32,}={0,2})\b"),
    ("datadog-key", "Datadog API key", r"(?i)datadog.{0,20}[:=]\s*['\"]?([a-f0-9]{32})\b"),
    ("new-relic-key", "New Relic key", r"\b(NRAK-[A-Z0-9]{27})\b"),
    ("sentry-token", "Sentry auth token", r"\b(sntrys_[A-Za-z0-9_=]{60,})"),
    ("sentry-dsn", "Sentry DSN with secret", r"(https://[a-f0-9]{32}:[a-f0-9]{32}@[a-z0-9.]+/\d+)"),
    ("algolia-admin", "Algolia admin key", r"(?i)algolia.{0,20}admin.{0,10}[:=]\s*['\"]?([a-f0-9]{32})\b"),
    ("firebase-fcm", "Firebase Cloud Messaging key", r"\b(AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140})\b"),
    ("mapbox-secret", "Mapbox secret token", r"\b(sk\.eyJ[A-Za-z0-9_\-]{50,}\.[A-Za-z0-9_\-]{20,})\b"),
    ("okta-token", "Okta API token", r"(?i)okta.{0,20}[:=]\s*['\"]?(00[A-Za-z0-9_\-]{40})\b"),
    ("auth0-secret", "Auth0 client secret", r"(?i)auth0.{0,20}secret.{0,5}[:=]\s*['\"]?([A-Za-z0-9_\-]{64})\b"),
    ("atlassian-token", "Atlassian API token", r"\b(ATATT3[A-Za-z0-9_\-=]{180,})\b"),
    ("asana-token", "Asana token", r"\b(\d/\d{16}:[a-f0-9]{32})\b"),
    ("linear-key", "Linear API key", r"\b(lin_api_[A-Za-z0-9]{40})\b"),
    ("notion-token", "Notion integration token", r"\b((?:secret_|ntn_)[A-Za-z0-9]{43,46})\b"),
    ("airtable-pat", "Airtable token", r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b"),
    ("figma-token", "Figma token", r"\b(figd_[A-Za-z0-9_\-]{40})\b"),
    ("dropbox-token", "Dropbox token", r"\b(sl\.[A-Za-z0-9_\-]{130,})\b"),
    ("contentful-token", "Contentful token", r"\b(CFPAT-[A-Za-z0-9_\-]{43})\b"),
    ("doppler-token", "Doppler token", r"\b(dp\.(?:pt|st|sa|ct)\.[A-Za-z0-9]{40,44})\b"),
    ("ngrok-token", "ngrok authtoken", r"(?i)ngrok.{0,20}[:=]\s*['\"]?([0-9a-zA-Z]{20,30}_[0-9a-zA-Z]{20,30})\b"),
    ("age-secret-key", "age encryption key", r"\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b"),
    ("jwt", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
    # keys and generic
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ("putty-key", "PuTTY private key", r"PuTTY-User-Key-File-\d:"),
    ("basic-auth-url", "Credentials in URL", r"\bhttps?://([^\s:/@'\"]+:[^\s@'\"/]{3,})@(?!example\.com)[^\s'\"]+"),
    ("generic-password", "Hard-coded password", r"(?i)\b(?:password|passwd|pwd|db_pass|secret_key|client_secret)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"),
    ("generic-api-key", "Hard-coded API key or token", r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{20,})['\"]"),
]

PATTERNS = [(pid, desc, re.compile(rx)) for pid, desc, rx in _P]

# Generic rules also need some randomness, or "password = 'changeme123'" style
# examples in docs would block every commit.
GENERIC = {"generic-password", "generic-api-key", "basic-auth-url", "db-url-password"}

PLACEHOLDERS = re.compile(r"(?i)^(?:x+|\*+|\.+|<[^>]+>|\$\{?[A-Z_]+\}?|%\(?[a-z_]+\)?s?|changeme.*|password.*|admin\d*|letmein.*|qwerty.*|123456.*|your[_-].*|example.*|dummy.*|test.*|fake.*|sample.*|placeholder.*|redacted|null|none|todo|xxx.*)$")

BLOCKED_FILES = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa", "id_dsa", "id_ecdsa",
    "id_ed25519", "*.ppk", ".npmrc", ".pypirc", "credentials.json", "service-account*.json", ".htpasswd",
    "*.kdbx", "terraform.tfstate", "terraform.tfstate.backup", ".git-credentials", ".netrc",
]
SAFE_FILES = [".env.example", ".env.sample", ".env.template", ".env.dist", "*.pub"]
