# HelseID Java client

Two Spring Boot examples show how to sign a user in with HelseID and how to call a protected API from a background service. The examples use the HelseID test environment. You can run the tests without a HelseID account.

## Components

```mermaid
flowchart LR
    B[Browser] -->|Sign in| W["authorization-code · 8089"]
    W -->|PAR and code exchange| H[HelseID test server]
    C[client-credentials] -->|Client assertion and DPoP proof| H
    C -->|Access token and DPoP proof| A["demo-api · 9090"]
    A -->|Public signing keys| H
    W -. uses .-> L[common]
    C -. uses .-> L
```

| Module | What it does | Where to start |
| --- | --- | --- |
| [authorization-code](authorization-code/) | Starts browser sign-in, sends a pushed authorization request (PAR) and exchanges the code using PKCE. | [Authorization request resolver](authorization-code/src/main/java/com/example/security/PARAuthorizationWithPkceRequestResolver.java) |
| [client-credentials](client-credentials/) | Obtains a service token and calls the API once at startup. | [ClientCredentialsExample](client-credentials/src/main/java/com/example/ClientCredentialsExample.java) |
| [common](common/) | Signs client assertions and creates Demonstrating Proof of Possession (DPoP) proofs for both clients. | [DPoPProofBuilder](common/src/main/java/com/example/security/dpop/DPoPProofBuilder.java) |
| [demo-api](demo-api/) | Checks access tokens, audience and scope pairs, and DPoP proofs. | [ResourceServerConfiguration](demo-api/src/main/java/com/example/security/ResourceServerConfiguration.java) |

## Build and test

[GitHub Actions](https://github.com/hammadirshad/HelseId-java-client/actions/workflows/maven.yml) runs `mvn verify` on Temurin 25 for pushes and pull requests to `main`. You can also start the **Maven build** workflow manually. The build needs no HelseID credentials.

Use JDK 25 and Maven 3.9.x. Run these commands from the repository root.

```sh
mvn clean install
```

This installs the shared library locally and runs the [API tests](demo-api/src/test/java/com/example/security/). To run just those tests, use `mvn -pl demo-api test`. The integration tests start two loopback servers on temporary ports and generate fresh keys. They exercise signed tokens and HTTP requests without contacting NHN.

## Run the examples

For live requests, check the [web client](authorization-code/src/main/resources/application.yaml), [service client](client-credentials/src/main/resources/application.yaml) and [API](demo-api/src/main/resources/application.yaml) settings against your HelseID test registrations. Each client needs its own registered public key and matching private key. Treat all keys in this repository as public sample data. Supply real keys through protected external files and keep them out of Git.

### Sign a user in

```sh
mvn -pl authorization-code spring-boot:run
```

Open [localhost:8089](http://localhost:8089/) and select **Sign in with HelseID**. The registered redirect URI must match `http://localhost:8089/callback`.

> [!WARNING]
> **Demo only. Use a synthetic test identity.** After sign-in with `https://helseid-sts.test.nhn.no`, the page shows the name, full PID, security level and decoded ID token and UserInfo claims when available. Select **Token info** to jump to the details. Keep screenshots private and remove this view before production use. Other issuers see only the sign-in status.

```mermaid
sequenceDiagram
    participant B as Browser
    participant W as Web client
    participant H as HelseID
    B->>W: Sign in
    W->>H: Push request with state and S256 PKCE challenge
    H-->>W: Return request_uri
    W-->>B: Redirect to HelseID with request_uri
    B->>H: Authenticate
    H-->>B: Redirect to callback with code and state
    B->>W: Follow redirect
    W->>H: Exchange code with verifier and client assertion
    H-->>W: Return tokens
    W-->>B: Show warning and decoded claims for test identities
```

### Call the API without a user

Start the API first. Check that the public route works and the protected route requires a proof.

```sh
mvn -pl demo-api spring-boot:run
```

In a second terminal, run the following from the repository root.

```sh
curl -i http://localhost:9090/                 # 200 with a JSON message
curl -i http://localhost:9090/api/client-name  # 401 without credentials
mvn -pl client-credentials spring-boot:run
```

The client requests `nhn:helseid-public-samplecode/client-credentials` and calls `GET /api/client-name`. On success, look for `Response from API using DPoP` in the client log.

```mermaid
sequenceDiagram
    participant C as Service client
    participant H as HelseID
    participant A as Demo API
    C->>H: Request token with private_key_jwt and DPoP
    opt HelseID requests a nonce
        H-->>C: DPoP-Nonce
        C->>H: Retry with a fresh proof containing the nonce
    end
    H-->>C: Return key-bound access token
    C->>A: GET /api/client-name with token and new proof
    A->>A: Check token, audience, scope and proof binding
    A-->>C: Return client name and parent organisation number
```

## Security considerations

Read NHN’s [HelseID security profile](https://utviklerportal.nhn.no/informasjonstjenester/helseid/protokoller-og-sikkerhetsprofil/sikkerhetsprofil/docs/sikkerhetsprofil_enmd) and [security requirements](https://utviklerportal.nhn.no/informasjonstjenester/helseid/protokoller-og-sikkerhetsprofil/sikkerhetsprofil/docs/sikkerhetskrav_enmd) before adapting these examples.

- **Client authentication (SK2–SK5)** uses `private_key_jwt` with a 10-second assertion lifetime. Keep clocks synchronized.
- **Token handling (SK7–SK8)** keeps raw tokens on the server. The demo intentionally displays decoded test claims for learning. SK8 prohibits exposing token contents to end users in production. The former `/api/token-info` routes remain removed.
- **API validation (SA1–SA6)** requires DPoP on protected routes. The decoder checks the signature, `at+jwt` type, issuer, expiry, activation time and a matching audience and scope. A plain Bearer request is rejected.
- **Deployment** requires further review. The loopback examples use HTTP for local development. Configure TLS 1.2 or newer, preferably TLS 1.3, and register the corresponding HTTPS URLs before deployment. Review callback issuer validation, ID token checks and DPoP replay protection against the current NHN requirements. Passing the local tests does not establish full compliance.

## Contributor

**[hammadirshad](https://github.com/hammadirshad/HelseId-java-client/commits?author=hammadirshad)**
