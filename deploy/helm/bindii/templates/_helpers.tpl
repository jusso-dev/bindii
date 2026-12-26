{{/* Names */}}
{{- define "bindii.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "bindii.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "bindii.commonLabels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "bindii.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "bindii.labels" -}}
{{ include "bindii.commonLabels" . }}
app.kubernetes.io/component: proxy
{{- end }}

{{- define "bindii.selectorLabels" -}}
app.kubernetes.io/name: {{ include "bindii.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: proxy
{{- end }}

{{- define "bindii.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "bindii.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* image renders repository:tag or repository@digest. */}}
{{- define "bindii.image" -}}
{{- $img := index . 0 }}{{- $root := index . 1 }}
{{- if $img.digest }}
{{- printf "%s@%s" $img.repository $img.digest }}
{{- else }}
{{- printf "%s:%s" $img.repository (default $root.Chart.AppVersion $img.tag) }}
{{- end }}
{{- end }}

{{/* oneVolume is not empty if the pod has a volume for its state, and is stopped before the next one starts. */}}
{{- define "bindii.oneVolume" -}}
{{- if and (eq .Values.kind "Deployment") .Values.persistence.enabled }}yes{{ end }}
{{- end }}

{{/* severalReplicas is not empty if a Deployment may have more than one pod. */}}
{{- define "bindii.severalReplicas" -}}
{{- if and (eq .Values.kind "Deployment") (or .Values.autoscaling.enabled (gt (int .Values.replicaCount) 1)) }}yes{{ end }}
{{- end }}

{{/* sharedSecret is the file with the secret that all pods have, if there is one. */}}
{{- define "bindii.sharedSecret" -}}
{{- dig "identity" "correlation" "secret_file" "" (fromYaml (include "bindii.config" .)) }}
{{- end }}

{{/* config renders the bindii.yaml the pod loads. */}}
{{- define "bindii.config" -}}
{{- $base := dict
  "server" (dict "listen" (printf ":%d" (int .Values.service.targetPort)) "admin_listen" "127.0.0.1:9876")
  "admin" (dict "socket" "/run/bindii/admin.sock")
  "upstream" (dict "url" .Values.upstream.url)
  "mode" .Values.mode
  "logging" (dict "level" "info" "format" "json")
  "state" (dict "data_dir" "/var/lib/bindii" "max_memory_mb" (int .Values.maxMemoryMB))
}}
{{- if not (include "bindii.oneVolume" .) }}
{{- /* While other pods serve, some nodes still send requests to one that is going away. */}}
{{- $_ := set $base.server "shutdown_delay" "5s" }}
{{- end }}
{{- if .Values.adminService.enabled }}
{{- $_ := set $base.server "admin_listen" (printf ":%d" (int .Values.adminService.port)) }}
{{- $_ := set $base.admin "allow_remote" true }}
{{- $_ := set $base.admin "tls" (dict "cert_file" "/etc/bindii/admin-tls/tls.crt" "key_file" "/etc/bindii/admin-tls/tls.key") }}
{{- end }}
{{- if .Values.metrics.enabled }}
{{- $_ := set $base "observability" (dict "metrics" (dict "enabled" true "listen" (printf ":%d" (int .Values.metrics.port)) "bearer_token_file" (printf "/etc/bindii/secrets/%s" .Values.metrics.bearerTokenSecretKey))) }}
{{- end }}
{{- toYaml (mustMergeOverwrite $base (deepCopy .Values.config)) }}
{{- end }}
