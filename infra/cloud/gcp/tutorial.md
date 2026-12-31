# Install AiSOC on Google Cloud

<walkthrough-tutorial-duration duration="20"></walkthrough-tutorial-duration>

This creates one VM in your project running AiSOC, reachable over HTTPS on
its own address from the network range you allow. It runs on your bill; the
VM is `e2-standard-4` (Small) or `e2-standard-8` (Medium).

## Choose the project

<walkthrough-project-setup></walkthrough-project-setup>

```sh
gcloud config set project <walkthrough-project-id/>
```

## Answer the questions

Edit the values, then run it:

```sh
cat > terraform.tfvars <<'EOF2'
project_id   = "<walkthrough-project-id/>"
region       = "us-central1"
zone         = "us-central1-a"
size         = "small"        # or "medium": adds the event lake and entity graph
access       = "private"      # or "public": also a static external IP
allowed_cidr = "10.0.0.0/8"   # only this range can open the console
hostname     = ""             # optional internal DNS name or domain
admin_email  = "you@example.com"
EOF2
```

A private VM needs Cloud NAT on its network to pull images.

## Create it

```sh
terraform init && terraform apply
```

The VM installs AiSOC on first boot, which takes about 15 minutes.

## Sign in

```sh
terraform output console_url
gcloud secrets versions access latest --secret "$(terraform output -raw admin_password_secret)"
```

Open the console URL and sign in with your email and that password. The
browser warns until you trust this install's certificate authority, which you
can download from the `root_certificate` output.

## Remove it

```sh
terraform destroy
```
