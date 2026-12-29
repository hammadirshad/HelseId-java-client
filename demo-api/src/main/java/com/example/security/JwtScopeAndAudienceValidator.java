package com.example.security;

import com.example.config.OAuth2ClientResourceDetailProperties.Detail;
import java.util.List;
import lombok.AllArgsConstructor;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

@AllArgsConstructor
public class JwtScopeAndAudienceValidator implements OAuth2TokenValidator<Jwt> {

  private final List<Detail> details;

  @Override
  public OAuth2TokenValidatorResult validate(Jwt jwt) {
    List<String> audiences = jwt.getAudience();
    List<String> scopes = JwtScopes.from(jwt);
    if (audiences != null && details.stream().anyMatch(detail ->
        audiences.contains(detail.getAudience()) && scopes.contains(detail.getScope()))) {
      return OAuth2TokenValidatorResult.success();
    }

    return OAuth2TokenValidatorResult.failure(
        new OAuth2Error("invalid_token", "No matching audience and scope", null));
  }
}
