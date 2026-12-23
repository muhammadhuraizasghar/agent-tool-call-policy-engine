FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /policyengine ./cmd/policyengine

FROM alpine:3.20
COPY --from=build /policyengine /usr/local/bin/policyengine
COPY examples/policy.yaml /etc/policyengine/policy.yaml
EXPOSE 8080
ENTRYPOINT ["policyengine", "serve", "-policy", "/etc/policyengine/policy.yaml", "-addr", ":8080", "-audit", "/tmp/decisions.jsonl"]
