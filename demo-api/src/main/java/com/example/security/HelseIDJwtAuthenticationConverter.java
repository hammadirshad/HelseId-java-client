package com.example.security;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;

@Service
public class HelseIDJwtAuthenticationConverter implements
    Converter<Jwt, AbstractAuthenticationToken> {

  public static final String DEFAULT_AUTHORITY_PREFIX = "HelseID_SCOPE_";

  @Override
  public AbstractAuthenticationToken convert(Jwt jwt) {
    var authorities = JwtScopes.from(jwt).stream()
        .map(scope -> new SimpleGrantedAuthority(DEFAULT_AUTHORITY_PREFIX + scope))
        .toList();
    return new JwtAuthenticationToken(jwt, authorities, jwt.getSubject());
  }
}
