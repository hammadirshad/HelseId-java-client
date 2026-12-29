package com.example.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.example.DemoApplication;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

class AccessTokenDecoderTest {
  private static final String ISSUER = "https://issuer.example";
  private static HttpServer server;
  private static ConfigurableApplicationContext api;
  private static URI endpoint;
  private static RSAKey key;
  private static JwtDecoder decoder;

  @BeforeAll
  static void setup() throws Exception {
    key = new RSAKeyGenerator(2048).keyID("test").generate();
    byte[] jwks = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/keys", exchange -> {
      try (exchange) {
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, jwks.length);
        exchange.getResponseBody().write(jwks);
      }
    });
    server.start();

    String prefix = "--spring.security.oauth2.resourceserver.";
    api = SpringApplication.run(DemoApplication.class,
        "--server.address=127.0.0.1", "--server.port=0",
        prefix + "jwt.issuer-uri=" + ISSUER,
        prefix + "jwt.jwk-set-uri=http://127.0.0.1:" + server.getAddress().getPort() + "/keys",
        prefix + "detail[0].audience=api", prefix + "detail[0].scope=read");
    decoder = api.getBean(JwtDecoder.class);
    String port = api.getEnvironment().getRequiredProperty("local.server.port");
    endpoint = URI.create("http://127.0.0.1:" + port + "/api/secured");
  }

  @AfterAll
  static void stopServer() {
    if (api != null) {
      api.close();
    }
    if (server != null) {
      server.stop(0);
    }
  }

  private JWTClaimsSet.Builder claims() {
    Instant now = Instant.now();
    return new JWTClaimsSet.Builder().issuer(ISSUER).audience("api").subject("client")
        .claim("scope", List.of("read")).notBeforeTime(Date.from(now.minusSeconds(120)))
        .expirationTime(Date.from(now.plusSeconds(120)));
  }

  private String sign(String type, JWTClaimsSet.Builder claims) throws Exception {
    var header = new JWSHeader.Builder(JWSAlgorithm.RS256)
        .type(new JOSEObjectType(type)).keyID(key.getKeyID()).build();
    var token = new SignedJWT(header, claims.build());
    token.sign(new RSASSASigner(key));
    return token.serialize();
  }

  @Test
  void acceptsSignedAccessToken() throws Exception {
    assertEquals("client", decoder.decode(sign("at+jwt", claims())).getSubject());
  }

  @Test
  void rejectsGenericJwt() {
    assertThrows(JwtException.class, () -> decoder.decode(sign("JWT", claims())));
  }

  @Test
  void rejectsDifferentIssuer() {
    assertThrows(JwtException.class, () -> decoder.decode(sign("at+jwt", claims().issuer(ISSUER + "/"))));
  }

  @Test
  void rejectsMissingTimestamps() {
    assertThrows(JwtException.class, () -> decoder.decode(sign("at+jwt", claims().expirationTime(null))));
    assertThrows(JwtException.class, () -> decoder.decode(sign("at+jwt", claims().notBeforeTime(null))));
  }

  @Test
  void rejectsExpiredOrFutureTokens() {
    Instant now = Instant.now();
    assertThrows(JwtException.class, () -> decoder.decode(
        sign("at+jwt", claims().expirationTime(Date.from(now.minusSeconds(30))))));
    assertThrows(JwtException.class, () -> decoder.decode(
        sign("at+jwt", claims().notBeforeTime(Date.from(now.plusSeconds(30))))));
  }

  @Test
  void rejectsBearerEvenWithValidAccessToken() throws Exception {
    var request = HttpRequest.newBuilder(endpoint)
        .header("Authorization", "Bearer " + sign("at+jwt", claims())).build();
    try (var client = HttpClient.newHttpClient()) {
      var response = client.send(request, HttpResponse.BodyHandlers.discarding());
      assertEquals(401, response.statusCode());
      assertEquals("DPoP", response.headers().firstValue("WWW-Authenticate").orElseThrow().split(" ", 2)[0]);
    }
  }

  @Test
  void acceptsProofBoundToAccessTokenAndRequest() throws Exception {
    var response = sendWithProof(endpoint);
    assertEquals(200, response.statusCode());
    assertEquals("{\"message\":\"secured\"}", response.body());
  }

  @Test
  void rejectsProofForDifferentEndpoint() throws Exception {
    assertEquals(401, sendWithProof(endpoint.resolve("/api/client-name")).statusCode());
  }

  private HttpResponse<String> sendWithProof(URI proofTarget) throws Exception {
    var clientKey = new RSAKeyGenerator(2048).generate();
    String token = sign("at+jwt", claims().claim("cnf",
        Map.of("jkt", clientKey.computeThumbprint().toString())));
    byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII));
    var header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType("dpop+jwt"))
        .jwk(clientKey.toPublicJWK()).build();
    var payload = new JWTClaimsSet.Builder().jwtID(UUID.randomUUID().toString())
        .issueTime(new Date()).claim("htm", "GET").claim("htu", proofTarget.toString())
        .claim("ath", Base64.getUrlEncoder().withoutPadding().encodeToString(digest)).build();
    var proof = new SignedJWT(header, payload);
    proof.sign(new RSASSASigner(clientKey));
    var request = HttpRequest.newBuilder(endpoint).header("Authorization", "DPoP " + token)
        .header("DPoP", proof.serialize()).build();
    try (var client = HttpClient.newHttpClient()) {
      return client.send(request, HttpResponse.BodyHandlers.ofString());
    }
  }
}
