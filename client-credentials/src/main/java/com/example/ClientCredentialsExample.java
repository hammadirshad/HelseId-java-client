package com.example;

import com.example.model.DPoPToken;
import com.example.service.HelseIDDPoPClientCredentialTokenService;
import com.example.service.HelseIdErrorResponseErrorHandler;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

@Slf4j
@Service
@RequiredArgsConstructor
public class ClientCredentialsExample implements ApplicationRunner {

  private final RestClient.Builder builder;
  private final HelseIDDPoPClientCredentialTokenService helseIDDPoPClientCredentialTokenService;

  public RestClient restClient(RestClient.Builder builder) {
    return builder.defaultStatusHandler(new HelseIdErrorResponseErrorHandler()).build();
  }

  @Override
  public void run(ApplicationArguments args) {
    String requestUrl = "http://localhost:9090/api/client-name";

    try {
      DPoPToken dPoPToken =
          helseIDDPoPClientCredentialTokenService.getAccessToken(requestUrl, HttpMethod.GET.name());
      request(dPoPToken, requestUrl);
    } catch (Exception e) {
      log.error("DPoP request failed ({})", e.getClass().getSimpleName());
    }
  }

  private void request(DPoPToken dPoPToken, String requestUrl) {
    String response = restClient(builder)
        .get()
        .uri(requestUrl)
        .header(HttpHeaders.AUTHORIZATION, "DPoP " + dPoPToken.getTokenValue())
        .header("DPoP", dPoPToken.getDPoPHeader())
        .retrieve()
        .body(String.class);
    if (response != null) {
      log.info("Response from API using DPoP: {}", response);
    }
  }
}
