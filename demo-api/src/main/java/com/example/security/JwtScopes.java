package com.example.security;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import org.springframework.security.oauth2.jwt.Jwt;

final class JwtScopes {
  private JwtScopes() {}

  static List<String> from(Jwt jwt) {
    Object scope = jwt.getClaims().get("scope");
    if (scope instanceof Collection<?> values && values.stream().allMatch(String.class::isInstance)) {
      return values.stream().map(String.class::cast).filter(s -> !s.isBlank()).toList();
    }
    if (scope instanceof String value) {
      return Arrays.stream(value.split(" ")).filter(s -> !s.isBlank()).toList();
    }
    return List.of();
  }
}
