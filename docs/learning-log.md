# Learning log

My own answers to the SPEC section 13 checkpoint questions, written after each
Terraform, GCP or Kubernetes milestone.

## Terraform and GCP

### What is in the state file, and what breaks if two people apply at once?

### Why two root configurations? What would `destroy` remove if there were one?

### How does GitHub get into GCP without a key? Trace the token step by step.

### Region vs zone: what happens to this cluster if its zone fails?

### Break it: console label change, `terraform plan`, drift

## Kubernetes

### Deployment vs StatefulSet vs Job vs CronJob: why is each used here?

### What is the difference between liveness and readiness failing?

### Tag vs digest: what can go wrong with `:latest`?

### What could an attacker do with the scanner's service account?

### Break it: delete a pod, stop Postgres, bad digest, OOMKilled
