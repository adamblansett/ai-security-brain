package aegisbrain.admission

import future.keywords.in

default allow := false

deny[msg] {
    c := input.request.object.spec.template.spec.containers[_]
    c.securityContext.privileged == true
    msg := sprintf("[K8S-001] Privileged container disallowed: %s", [c.name])
}

deny[msg] {
    c := input.request.object.spec.template.spec.containers[_]
    c.securityContext.runAsNonRoot != true
    input.request.object.spec.template.spec.securityContext.runAsNonRoot != true
    msg := sprintf("[K8S-002] Container must run as non-root: %s", [c.name])
}

deny[msg] {
    pod_spec := input.request.object.spec.template.spec
    pod_spec.hostNetwork == true
    msg := "[K8S-003] hostNetwork is disallowed"
}

deny[msg] {
    c := input.request.object.spec.template.spec.containers[_]
    endswith(c.image, ":latest")
    msg := sprintf("[K8S-004] Mutable :latest tag disallowed: %s", [c.image])
}

deny[msg] {
    c := input.request.object.spec.template.spec.containers[_]
    c.securityContext.readOnlyRootFilesystem != true
    msg := sprintf("[K8S-005] readOnlyRootFilesystem must be true: %s", [c.name])
}

allow {
    count(deny) == 0
}
