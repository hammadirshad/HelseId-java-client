package com.example.service;

import com.example.model.DPoPToken;
import com.example.security.dpop.DPoPProofBuilder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Set;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizationContext;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AbstractOAuth2Token;
import org.springframework.security.oauth2.core.OAuth2AccessToken.TokenType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;

public class HelseIDDPoPClientCredentialTokenService {

  private final Clock clock = Clock.systemUTC();
  private final Duration clockSkew = Duration.ofSeconds(60);
  private final ClientRegistration clientRegistration;
  private final DPoPProofBuilder dPoPProofBuilder;
  private final OAuth2AuthorizedClientService oAuth2AuthorizedClientService;

  private final ClientCredentialsOAuth2AuthorizedClientProvider
      clientCredentialsAuthorizedClientProvider;

  public HelseIDDPoPClientCredentialTokenService(
      ClientRegistration clientRegistration,
      DPoPProofBuilder dPoPProofBuilder,
      OAuth2AuthorizedClientService oAuth2AuthorizedClientService,
      ClientCredentialsOAuth2AuthorizedClientProvider authorizedClientProvider) {
    this.clientRegistration = clientRegistration;
    this.dPoPProofBuilder = dPoPProofBuilder;
    this.oAuth2AuthorizedClientService = oAuth2AuthorizedClientService;
    clientCredentialsAuthorizedClientProvider = authorizedClientProvider;
  }

  public DPoPToken getAccessToken(String requestUrl, String requestMethod) {
    ClientRegistration clientRegistration = this.clientRegistration;

    OAuth2AuthorizedClient authorizedClient =
        oAuth2AuthorizedClientService.loadAuthorizedClient(
            clientRegistration.getRegistrationId(), clientRegistration.getClientName());

    if (authorizedClient == null
        || hasTokenExpired(authorizedClient.getAccessToken(), clockSkew)
        || !TokenType.DPOP.equals(authorizedClient.getAccessToken().getTokenType())) {
      authorizedClient = authorizeNewClient(clientRegistration);
    }

    OAuth2AccessToken accessToken = authorizedClient.getAccessToken();
    TokenType tokenType = accessToken.getTokenType();
    String tokenValue = accessToken.getTokenValue();
    Set<String> scopes = accessToken.getScopes();

    if (!TokenType.DPOP.equals(tokenType)) {
      throw new IllegalStateException("Expected a DPoP access token");
    }
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(tokenValue.getBytes(StandardCharsets.US_ASCII));
      String ath = Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
      String proof = dPoPProofBuilder.createDPoPProof(
          requestMethod, requestUrl, null, ath, clientRegistration);
      return new DPoPToken(tokenType.getValue(), tokenValue, scopes, proof);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }

  private OAuth2AuthorizedClient authorizeNewClient(ClientRegistration clientRegistration) {
    Authentication authentication = new HelseIDAuthentication(clientRegistration.getClientName());
    OAuth2AuthorizationContext context =
        OAuth2AuthorizationContext.withClientRegistration(clientRegistration)
            .principal(authentication)
            .build();
    OAuth2AuthorizedClient authorizedClient =
        clientCredentialsAuthorizedClientProvider.authorize(context);
    if (authorizedClient == null) {
      throw new IllegalStateException("Client credentials authorization was unavailable");
    }
    oAuth2AuthorizedClientService.saveAuthorizedClient(authorizedClient, authentication);
    return authorizedClient;
  }

  private boolean hasTokenExpired(AbstractOAuth2Token token, Duration clockSkew) {
    return token.getExpiresAt() != null
        && this.clock.instant().isAfter(token.getExpiresAt().minus(clockSkew));
  }

  private static final class HelseIDAuthentication extends AbstractAuthenticationToken {

    private final String principalName;

    public HelseIDAuthentication(String principalName) {
      super(new ArrayList<>());
      this.principalName = principalName;
    }

    @Override
    public Object getCredentials() {
      return null;
    }

    @Override
    public Object getPrincipal() {
      return principalName;
    }
  }
}
