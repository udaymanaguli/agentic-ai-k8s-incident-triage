# Agentic AI for Kubernetes Incident Triage

A read-only webhook investigates two Alertmanager alerts in the `triage-demo` namespace. It returns JSON to the caller and writes one JSON report per alert to stdout. Alertmanager discards webhook response bodies, so use the pod logs to read its reports.

A restart triggers a container-status lookup. A stalled deployment triggers an ownership walk from Deployment to ReplicaSet to Pod. A local Ollama model can choose the next evidence tool (Prometheus or Kubernetes warning events) after seeing the observations so far. The code derives the diagnosis and next step from Kubernetes reason codes. If the model is unavailable, the report identifies the rules fallback. Missing metrics are reported explicitly. Kubernetes status and events reflect the time of investigation, while Prometheus queries use the alert start time.

## Run on kind

From this directory, use a disposable kind context with Helm 3 and kubectl. If you need a cluster, run `kind create cluster --name triage` first. If you already have a disposable cluster, select its context and skip cluster creation. The stack downloads container images. Model mode also downloads approximately 400 MB of model weights.

```bash
kubectl config current-context  # Verify this is your disposable kind cluster.
kubectl create namespace triage-demo
kubectl -n triage-demo create configmap triage-code --from-file=agent.py
kubectl -n triage-demo apply -f deploy.yaml
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm upgrade --install triage-mon prometheus-community/kube-prometheus-stack \
  --version 94.5.0 --namespace monitoring --create-namespace -f stack.yaml --wait
```

To enable model-driven follow-ups, use an Ollama endpoint reachable from the webhook. For a disposable local model:

```bash
kubectl -n triage-demo run triage-model --image=alpine:3.23 --port=11434 \
  --env=OLLAMA_HOST=0.0.0.0:11434 --command -- sh -ec 'apk add --no-cache ollama && exec ollama serve'
kubectl -n triage-demo expose pod triage-model --port=11434
kubectl -n triage-demo wait --for=condition=Ready pod/triage-model --timeout=120s
kubectl -n triage-demo exec triage-model -- sh -ec \
  'until ollama list >/dev/null 2>&1; do sleep 2; done; ollama pull qwen2.5:0.5b'
kubectl -n triage-demo set env deploy/triage OLLAMA_URL=http://triage-model:11434 OLLAMA_MODEL=qwen2.5:0.5b
kubectl -n triage-demo rollout status deploy/triage
```

## Reproduce the incidents

```bash
kubectl -n triage-demo apply -f incidents.yaml
kubectl -n triage-demo logs -f deploy/triage
```

The first fixture tries to allocate 48 MiB in a container limited to 32 MiB after a 45-second delay. The second points a deployment at an unavailable image tag. Allow a few minutes for scrapes, rule evaluation, and webhook delivery. Check the report's `planner`, `checks`, `likely_cause`, `evidence`, and `next_step` fields. A memory sample can miss a short spike. An OOM termination alone cannot establish a leak.

The agent can list and read pods, events, deployments, and replica sets in its namespace. Its Prometheus tool uses fixed queries scoped to the alert's workload. It runs no remediation commands. This demo serves an internal webhook in a trusted local cluster.

Remove the two failing workloads after the test:

```bash
kubectl -n triage-demo delete -f incidents.yaml
```
