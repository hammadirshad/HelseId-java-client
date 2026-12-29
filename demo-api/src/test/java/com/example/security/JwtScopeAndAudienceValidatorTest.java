package com.example.security;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.example.config.OAuth2ClientResourceDetailProperties.Detail;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

class JwtScopeAndAudienceValidatorTest {
  private final JwtScopeAndAudienceValidator validator = new JwtScopeAndAudienceValidator(
      List.of(rule("api", "read"), rule("api", "write"), rule("other", "admin")));

  private static Detail rule(String audience, String scope) {
    Detail detail = new Detail();
    detail.setAudience(audience);
    detail.setScope(scope);
    return detail;
  }

  private static Jwt.Builder token() {
    return Jwt.withTokenValue("test").header("alg", "RS256").subject("client");
  }

  private void assertWriteAccess(Jwt jwt) {
    assertFalse(validator.validate(jwt).hasErrors());
    assertTrue(new HelseIDJwtAuthenticationConverter().convert(jwt).getAuthorities()
        .contains(new SimpleGrantedAuthority("HelseID_SCOPE_write")));
  }

  @Test
  void acceptsLaterRuleForSameAudience() {
    assertWriteAccess(token().audience(List.of("api")).claim("scope", List.of("write")).build());
  }

  @Test
  void acceptsSpaceSeparatedScopes() {
    assertWriteAccess(token().audience(List.of("api")).claim("scope", "profile write").build());
  }

  @Test
  void rejectsScpWithoutScope() {
    assertTrue(validator.validate(token().audience(List.of("api"))
        .claim("scp", "profile, write").build()).hasErrors());
  }

  @Test
  void rejectsScopeForAnotherAudience() {
    assertTrue(validator.validate(token().audience(List.of("api"))
        .claim("scope", List.of("admin")).build()).hasErrors());
  }

  @Test
  void rejectsMissingClaims() {
    assertTrue(validator.validate(token().claim("scope", List.of("read")).build()).hasErrors());
    assertTrue(validator.validate(token().audience(List.of("api")).build()).hasErrors());
  }

  @Test
  void rejectsMalformedScopeWithoutFallingBackToScp() {
    Jwt jwt = token().audience(List.of("api")).claim("scope", List.of("read", 42))
        .claim("scp", "write").build();
    assertTrue(validator.validate(jwt).hasErrors());
    assertTrue(new HelseIDJwtAuthenticationConverter().convert(jwt).getAuthorities().isEmpty());
  }
}
