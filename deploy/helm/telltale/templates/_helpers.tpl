{{- define "telltale.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "telltale.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else if contains (include "telltale.name" .) .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "telltale.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "telltale.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "telltale.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "telltale.selectorLabels" -}}
app.kubernetes.io/name: {{ include "telltale.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: all
{{- end }}

{{/* The DNS port inside the pod: 53 on the host network, else dnsPort. */}}
{{- define "telltale.dnsPort" -}}
{{- if .Values.hostNetwork }}53{{ else }}{{ .Values.dnsPort }}{{ end }}
{{- end }}

{{/* REQ: DNS-002/003 — encrypted DNS is on, and the TLS Secret that serves it. */}}
{{- define "telltale.encrypted" -}}
{{- if or .Values.encrypted.dot.enabled .Values.encrypted.doh.enabled .Values.encrypted.doq.enabled }}true{{ end }}
{{- end }}
{{- define "telltale.tlsSecret" -}}
{{- if .Values.encrypted.tls.certManager.enabled }}{{ include "telltale.fullname" . }}-dns-tls{{ else }}{{ .Values.encrypted.tls.secretName }}{{ end }}
{{- end }}
{{/* Ports inside the pod: the Service port on the host network, else an unprivileged one. */}}
{{- define "telltale.dotPort" -}}
{{- if .Values.hostNetwork }}{{ .Values.encrypted.dot.port }}{{ else }}8853{{ end }}
{{- end }}
{{- define "telltale.dohPort" -}}
{{- if .Values.hostNetwork }}{{ .Values.encrypted.doh.port }}{{ else }}8443{{ end }}
{{- end }}
{{- define "telltale.doqPort" -}}
{{- if .Values.hostNetwork }}{{ .Values.encrypted.doq.port }}{{ else }}8853{{ end }}
{{- end }}

{{/* REQ: CLU-009 — mode: scaled. */}}
{{- define "telltale.scaled" -}}
{{- if eq .Values.mode "scaled" }}true{{ end }}
{{- end }}
{{/* Every TelltaleDNS pod of this release (DNS goes to all of them in scaled mode unless service.dns.includeController is false). */}}
{{- define "telltale.podLabels" -}}
app.kubernetes.io/name: {{ include "telltale.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "telltale.resolverLabels" -}}
{{ include "telltale.podLabels" . }}
app.kubernetes.io/component: resolver
{{- end }}
{{- define "telltale.clusterSecret" -}}
{{- .Values.cluster.bootstrapSecret.existingSecret | default (printf "%s-cluster" (include "telltale.fullname" .)) }}
{{- end }}
{{/* REQ: FLT-017 — the ServiceAccount the controller (or allInOne pod) uses to watch pods. */}}
{{- define "telltale.serviceAccountName" -}}
{{- .Values.kubernetes.rbac.serviceAccountName | default (printf "%s-workloads" (include "telltale.fullname" .)) }}
{{- end }}
{{/* REQ: FLT-017, DNS-023 — the controller (or allInOne pod) reads the Kubernetes API: pods and
namespaces (kubernetes.enabled), Gateway API routes (kubernetes.gatewayApi.enabled), or both.
Renders "true" or nothing. */}}
{{- define "telltale.kubeApi" -}}
{{- if or .Values.kubernetes.enabled .Values.kubernetes.gatewayApi.enabled }}true{{ end }}
{{- end }}
{{/* REQ: FLT-017 — an IPv4 CIDR's reverse zone, rounded to whole octets (10.42.0.0/16 →
42.10.in-addr.arpa). Empty for anything else. */}}
{{- define "telltale.reverseZone" -}}
{{- $parts := splitList "/" . }}
{{- if eq (len $parts) 2 }}
{{- $octets := splitList "." (index $parts 0) }}
{{- $keep := div (atoi (index $parts 1)) 8 }}
{{- if and (eq (len $octets) 4) (gt $keep 0) }}
{{- $rev := list }}
{{- range $i := until (int $keep) }}{{ $rev = prepend $rev (index $octets $i) }}{{ end }}
{{- printf "%s.in-addr.arpa" (join "." $rev) }}
{{- end }}
{{- end }}
{{- end }}
{{/* REQ: FLT-017 — TelltaleDNS's own pods ask CoreDNS, not their own Service: with the
kubelet's cluster DNS pointed at TelltaleDNS, they'd otherwise start by asking themselves. */}}
{{- define "telltale.podDns" -}}
{{- if and .Values.kubernetes.enabled .Values.kubernetes.ownPodsUseClusterDns }}
dnsPolicy: None
dnsConfig:
  nameservers: [{{ .Values.kubernetes.clusterDns | quote }}]
  searches:
    - {{ printf "%s.svc.%s" .Release.Namespace .Values.kubernetes.clusterDomain }}
    - {{ printf "svc.%s" .Values.kubernetes.clusterDomain }}
    - {{ .Values.kubernetes.clusterDomain }}
  options: [{ name: ndots, value: "5" }]
{{- else if .Values.hostNetwork }}
dnsPolicy: ClusterFirstWithHostNet
{{- end }}
{{- end }}
{{/* REQ: UPS-004, OPS-002 (ADR-295) — the default upstream set the chart adds (empty: none). */}}
{{- define "telltale.defaultUpstreamSet" -}}
{{- $d := .Values.defaultUpstreams | default dict }}
{{- $d.set | default "" }}
{{- end }}
{{/* `config` has an upstream or an upstream group of its own: an array table (`[[upstream]]`, also
spaced or indented) or an inline array (`upstream = [`). Not a route's `upstream_group = "x"`
(a string), and not a comment. Known limits: a quoted key (`[["upstream"]]`) is not read (the defaults are
then added beside it), and the word at the start of a line inside a multi-line string counts (the
defaults stay out); both are pinned in first-hour-test.sh. */}}
{{- define "telltale.configNamesUpstream" -}}
{{- if regexMatch `(?m)^[ \t]*(\[\[[ \t]*upstream(_group)?[ \t]*\]\]|upstream(_group)?[ \t]*=[ \t]*\[)` (.Values.config | toString) }}true{{ end }}
{{- end }}
{{/* The default set's TOML text, when it applies (no trailing newline); empty otherwise. */}}
{{- define "telltale.defaultUpstreams" -}}
{{- $set := include "telltale.defaultUpstreamSet" . }}
{{- if and $set (not (include "telltale.configNamesUpstream" .)) }}
{{- .Files.Get (printf "files/upstreams/%s.toml" $set) | trimSuffix "\n" }}
{{- end }}
{{- end }}
{{/* REQ: OPS-002, CLU-009 (ADR-295) — the resolver pods get a PodDisruptionBudget: mode scaled, a
Deployment of 2 or more pods, and not switched off. Decided from the values alone. */}}
{{- define "telltale.resolverPdb" -}}
{{- $r := .Values.resolvers }}
{{- $b := $r.podDisruptionBudget | default dict }}
{{- if and (include "telltale.scaled" .) (eq $r.kind "Deployment") $b.enabled (ge (int $r.replicas) 2) }}true{{ end }}
{{- end }}
{{/* A budget number: an integer, or a percentage as a quoted string. Empty: nothing. */}}
{{- define "telltale.pdbNumber" -}}
{{- if kindIs "string" . }}{{ if hasSuffix "%" . }}{{ . | quote }}{{ else if . }}{{ int . }}{{ end }}{{ else if not (kindIs "invalid" .) }}{{ int . }}{{ end }}
{{- end }}
{{/* REQ: OBS-003, OPS-002 (ADR-295) — the value of `[telemetry.qlog] retention_bytes` the chart writes (empty:
no line). qlog.retentionBytes as given; else, with a volume the chart creates and a plain quantity
(a whole number, with Ki, Mi, Gi, k, M or G), half of it (a third in mode scaled, where resolver pods
ship their logs to the volume too) when that is under the node's 2 GiB default, and never under 64 MiB. A quantity with a fraction, an exponent, a leading zero or in terabytes is not
read: no line, so the node's default stays. int64 sums only (no 32-bit overflow). */}}
{{- define "telltale.qlogRetentionBytes" -}}
{{- $q := .Values.qlog | default dict }}
{{- if $q.retentionBytes }}
{{- if kindIs "string" $q.retentionBytes }}{{ $q.retentionBytes | quote }}{{ else }}{{ int64 $q.retentionBytes }}{{ end }}
{{- else if and .Values.persistence.enabled (not .Values.persistence.existingClaim) }}
{{- $size := .Values.persistence.size | toString }}
{{- if regexMatch `^[1-9][0-9]{0,8}(Ki|Mi|Gi|k|M|G)?$` $size }}
{{- $units := dict "" 1 "Ki" 1024 "k" 1000 "Mi" 1048576 "M" 1000000 "Gi" 1073741824 "G" 1000000000 }}
{{- $share := 2 }}{{ if include "telltale.scaled" . }}{{ $share = 3 }}{{ end }}
{{- $cap := div (mul (int64 (regexFind `^[0-9]+` $size)) (int64 (get $units (regexReplaceAll `^[0-9]+` $size "")))) (int64 $share) }}
{{- if lt $cap (int64 2147483648) }}{{ max $cap (int64 67108864) }}{{ end }}
{{- end }}
{{- end }}
{{- end }}
{{/* The controller's in-cluster cluster URL (what resolver pods join). */}}
{{- define "telltale.clusterURL" -}}
https://{{ include "telltale.fullname" . }}-cluster.{{ .Release.Namespace }}.svc:{{ .Values.cluster.port }}
{{- end }}
