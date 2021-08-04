## OPA

OPA is a generic project that is not tied to Kubernetes or any other
technology.

This section refers to the specifics of [OPA +
kube-mgmt](https://github.com/open-policy-agent/kube-mgmt) + `opa run
--server` for performing Kubernetes resource validation.

The `kube-mgmt` container is a sidecar that can be used in the context
of any application to leverage OPA do the heavy lifting inside your
applications and can register OPA policies on the OPA server that can
target your application internals for security and compliance.

For performing Kubernetes resource validation, `kube-mgmt` is used
along with `opa run --server`, so it is possible to register the OPA
server as the target of the Validating/Mutating Webhook Configuration
in Kubernetes.

The `kube-mgmt` sidecar discovers policies stored in `ConfigMap`
objects and registers them against the OPA server running next to
it.

The Kubernetes webhook is registered manually by the user, and points
to the OPA server running in this pod.

OPA policies can be built to the WASM target by using `opa build -t
wasm -e package/entrypoint file.wasm`.

### Inputs

OPA policies contain two Rego global variables:

- `input`: this global variable contains the Kubernetes
  `AdmissionReview` JSON-encoded object to be evaluated. OPA
  internally constructs an object that can be queried on its
  attributes.

- `data`: this global variable contains arbitrary information attached
  to the policy. The `kube-mgmt` sidecar populates `data.kubernetes`
  with the replicated data specified in its `--replicate` and
  `--replicate-cluster` API groups and kinds. `kube-mgmt` [populates
  the OPA server with this
  information](https://github.com/open-policy-agent/kube-mgmt/blob/f31a8233fd00eba8e68e39f62f9cb000b1bfe113/pkg/data/generic.go#L130-L195).

When a package is defined, it is usable by other package through
`data` as well. So, if you have a policy defined inside a package,
say:

```rego
package something

something = {
  "something": 42
}
```

Save this file as `something.rego`, for example.

Then, other package can consume it through `data.something`:

```rego
package entrypoint

import data.something # this refers to the previous `package something`

main = { "allowed": false, "reason": { something.something } }
```

Save this file as `entrypoint.rego`, for example. Now, let's execute the entrypoint:

```console
$ opa eval --data something.rego --data entrypoint.rego 'data.entrypoint.main'
{
  "result": [
    {
      "expressions": [
        {
          "value": {
            "allowed": false,
            "reason": [
              {
                "something": 42
              }
            ]
          },
          "text": "data.entrypoint.main",
          "location": {
            "row": 1,
            "col": 1
          }
        }
      ]
    }
  ]
}
```

So, fields within `data` can represent:

- A replicated set of resources from the Kubernetes API populated by
  the `kube-mgmt` sidecar: e.g. we allow our policies to read the
  existing namespaces by using `data.kubernetes.namespaces` because
  the `kube-mgmt` sidecar was executed with
  `--replicate-cluster=v1/namespaces`.

- Other modules, that define their own `package`, which is exported
  through `data` to the rest of the modules.

#### Frameworks

Since OPA policies are pretty raw in the sense that they receive a
JSON blob, and produce another JSON blob, we are missing the bits that
apply to Kubernetes exclusively:

1. Read the `AdmissionReview` `request` attribute object
1. Produce the `AdmissionReview` `response` attribute object

The policy is in charge of doing both things. As we can see, this is
the `main` [specified in the Kubernetes
tutorial](https://www.openpolicyagent.org/docs/latest/kubernetes-tutorial/#3-deploy-opa-on-top-of-kubernetes):

```rego
package system

# policies are defined in package kubernetes.admission
import data.kubernetes.admission

# this is the entrypoint of the policy
main = {
  "apiVersion": "admission.k8s.io/v1beta1",
  "kind": "AdmissionReview",
  "response": response,
}

default uid = ""

uid = input.request.uid

response = {
    "allowed": false,
    "uid": uid,
    "status": {
        "message": reason,
    },
} {
    # admission.deny here refers to the `deny` statements inside our `kubernetes.admission` package
    reason = concat(", ", admission.deny) # [1]
    reason != ""
}
else = {"allowed": true, "uid": uid}
```

Based on this, if we create our own policy (using the package
`kubernetes.admission` that we consume on the `main` object in the
previous listing in [1]), we can take advantage of this. Based on how
Rego works, if we don't make any `deny` statement that evaluates to
true, the `reason` here will be empty, and so we will evaluate to:

```rego
main = {
  "apiVersion": "admission.k8s.io/v1beta1",
  "kind": "AdmissionReview",
  "response": {"allowed": true, "uid": input.request.uid},
}
```

What will produce:

```json
{
    "apiVersion": "admission.k8s.io/v1beta1",
    "kind": "AdmissionReview",
    "response": {"allowed": true, "uid": input.request.uid},
}
```

What will accept the request. If any `deny` statement is present, then
`reason` will not be empty, and the evaluation will produce:

```json
{
    "apiVersion": "admission.k8s.io/v1beta1",
    "kind": "AdmissionReview",
    "response": {"allowed": false, "uid": input.request.uid, "status": { "message": "<reasons concatenated with ", ">" }},
}
```

#### Example policies

The following is a sample policy [defined in the
documentation](https://www.openpolicyagent.org/docs/latest/kubernetes-tutorial/#4-define-a-policy-and-load-it-into-opa-via-kubernetes)
that checks for a FQDN whitelist for ingress objects.

```rego
package kubernetes.admission

import data.kubernetes.namespaces

operations = {"CREATE", "UPDATE"}

deny[msg] {
	input.request.kind.kind == "Ingress"
	operations[input.request.operation]
	host := input.request.object.spec.rules[_].host
	not fqdn_matches_any(host, valid_ingress_hosts)
	msg := sprintf("invalid ingress host %q", [host])
}

valid_ingress_hosts = {host |
	whitelist := namespaces[input.request.namespace].metadata.annotations["ingress-whitelist"]
	hosts := split(whitelist, ",")
	host := hosts[_]
}

fqdn_matches_any(str, patterns) {
	fqdn_matches(str, patterns[_])
}

fqdn_matches(str, pattern) {
	pattern_parts := split(pattern, ".")
	pattern_parts[0] == "*"
	str_parts := split(str, ".")
	n_pattern_parts := count(pattern_parts)
	n_str_parts := count(str_parts)
	suffix := trim(pattern, "*.")
	endswith(str, suffix)
}

fqdn_matches(str, pattern) {
    not contains(pattern, "*")
    str == pattern
}
```

### Outputs

OPA policies return a JSON object. The JSON objects are complately up
to the policy itself. In the OPA case, the `AdmissionReview` object
with the `response` attribute populated is returned.

#### Custom outputs

```rego
package example

default hello = false

allow = response {
   response := {
       "allowed": true,
       "arbitrary-field": {"some-key": "some-value"},
       "another-arbitrary-field": {"some-key": "some-value"}
    }
}
```

By compiling with entrypoint `example/allow`, this policy returns the
following result:

```json
[
  {
    "result": true,
    "arbitrary-field": {
      "some-key": "some-value"
    },
    "another-arbitrary-field": {
      "some-key": "some-value"
    }
  }
]
```

## OPA Gatekeeper

OPA Gatekeeper defines policies in Rego as well. However, Gatekeeper
is focused on Kubernetes, and takes advantage of a custom resource
definition to specify policies:

- `ConstraintTemplate`: this custom resource definition defines a
  policy body (in the Rego language), the name it can be instantiated
  with (Gatekeeper will generate a CRD with this name), a descriptive
  name for the constraint template itself, and an optional OpenAPI v3
  schema that defines what properties can be configured on it when
  invoking it.

Gatekeeper policies work by returning a list of `violations` based on
the object to be reviewed and the passed parameters.

- Gatekeeper includes a Rego library that includes many helper
definitions. This definitions are originally [found
here](https://github.com/open-policy-agent/gatekeeper/blob/812b7c616c94934c09b0b303f8a6e3dc29246bb4/pkg/target/regolib/src.rego).

- The OPA constraint framework is what is used by [Gatekeeper to
initialize the
policy](https://github.com/open-policy-agent/frameworks/blob/82a32eecb70d737622c80a8ea6d4eca22b960536/constraint/pkg/client/client.go#L667),
and includes the previous [Rego
library](https://github.com/open-policy-agent/frameworks/blob/82a32eecb70d737622c80a8ea6d4eca22b960536/constraint/pkg/client/client.go#L683).

The `ConstraintTemplate` [creates the CRD, validates and then
**rewrites** the Rego
sources](https://github.com/open-policy-agent/frameworks/blob/82a32eecb70d737622c80a8ea6d4eca22b960536/constraint/pkg/client/client.go#L280)
specified in the `ConstraintTemplate` custom resource.

### Defining a policy

The following policy has a descriptive name `k3srequiredlabels`. It
will make Gatekeeper define a CRD with kind `K8sRequiredLabels` (the
name on `.spec.crd.spec.names.kind`), and `apiVersion`
`constraints.gatekeeper.sh/v1beta1` that can be used to instantiate
the policy as many times as we need inside a cluster.

Let's define the policy by creating a `ConstraintTemplate` with API
version `templates.gatekeeper.sh/v1beta1` first:

```yaml
apiVersion: templates.gatekeeper.sh/v1beta1
kind: ConstraintTemplate
metadata:
  name: k8srequiredlabels
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredLabels
      validation:
        # Schema for the `parameters` field
        openAPIV3Schema:
          properties:
            labels:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredlabels
        violation[{"msg": msg, "details": {"missing_labels": missing}}] {
          provided := {label | input.review.object.metadata.labels[label]}
          required := {label | label := input.parameters.labels[_]}
          missing := required - provided
          count(missing) > 0
          msg := sprintf("you must provide labels: %v", [missing])
        }
```

### Instantiating a policy

After having defined our policy, we can instantiate it using the
`kind` we used on the `ConstraintTemplate` to define the template in
the earlier step and API version `constraints.gatekeeper.sh/v1beta1`:

```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredLabels
metadata:
  name: all-must-have-owner
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Namespace"]
  parameters:
    message: "All namespaces must have an `owner` label that points to your company username"
    labels:
      - key: owner
        allowedRegex: "^[a-zA-Z]+.agilebank.demo$"
```

For every defined policy with `ConstraintTemplate` kind, a new CRD is
generated that can be instantiated, and that represents the policy
itself, with the given parameters in the instantiation itself.

### Inputs

Gatekeeper policies have a toplevel `input` object, that is built as
follows -- represented as JSON:

```json
{
  "input": {
    "review": {
      "object": {
        <Kubernetes API object to be reviewed in JSON format>
      }
    },
    "parameters": {
      <properties defined in the OpenAPI v3 schema of the ConstraintTemplate in JSON format>
    }
  }
}
```

### Outputs

Outputs in Gatekeeper are formed by a list of `violations`. If the
list of `violations` is empty, it is assumed that the request is
accepted.

A `violation` might contain a `msg` and `details` attributes, such as:

```rego
violation[{"msg": msg, "details": {}}] {
  value := input.review.object.metadata.namespace
  value == "default"
  msg := sprintf("Namespace should not be default: %v", [value])
}
```

The `msg` is a free form text message that will be returned to the API
server, while the `details` attribute represents an object that might
contain arbitrary content about the rejection and values that lead to
the rejection of the request. Example:

```rego
violation[{"msg": "some labels are missing", "details": {"missing_labels": missing_labels}}] {
```
