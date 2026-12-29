package com.example.security;

import com.example.config.OAuth2ClientResourceDetailProperties.Detail;
import com.example.config.OAuth2ClientResourceDetailProperties;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import java.time.Duration;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.web.DPoPAuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;

@Slf4j
@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class ResourceServerConfiguration {

  @Primary
  @Bean
  @ConditionalOnProperty(name = "spring.security.oauth2.resourceserver.jwt.jwk-set-uri")
  JwtDecoder jwtDecoderByJwkKeySetUri(
      OAuth2ResourceServerProperties oAuth2ResourceServerProperties,
      OAuth2ClientResourceDetailProperties oAuth2ClientDetailProperties) {
    OAuth2ResourceServerProperties.Jwt jwtProperties = oAuth2ResourceServerProperties.getJwt();

    NimbusJwtDecoder nimbusJwtDecoder =
        NimbusJwtDecoder.withJwkSetUri(jwtProperties.getJwkSetUri())
            .jwsAlgorithms(
                signatureAlgorithms ->
                    jwtProperties
                        .getJwsAlgorithms()
                        .forEach(
                            algorithm ->
                                signatureAlgorithms.add(SignatureAlgorithm.from(algorithm))))
            .jwtProcessorCustomizer(
                (processor) ->
                    processor.setJWSTypeVerifier(
                        new DefaultJOSEObjectTypeVerifier<>(
                            new JOSEObjectType("at+jwt"))))
            .build();

    JwtTimestampValidator timestamps = new JwtTimestampValidator(Duration.ofSeconds(5));
    timestamps.setAllowEmptyExpiryClaim(false);
    timestamps.setAllowEmptyNotBeforeClaim(false);
    nimbusJwtDecoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
        timestamps,
        new JwtIssuerValidator(jwtProperties.getIssuerUri()),
        new JwtScopeAndAudienceValidator(oAuth2ClientDetailProperties.getDetail())));
    return nimbusJwtDecoder;
  }

  @Bean
  public SecurityFilterChain filterChain(
      HttpSecurity http,
      HelseIDJwtAuthenticationConverter jwtAuthenticationConverter,
      OAuth2ClientResourceDetailProperties oAuth2ClientDetailProperties) {
    return http.authorizeHttpRequests(registry ->
            ResourceServerConfiguration.configureAuthorizeRequests(
                registry, oAuth2ClientDetailProperties))
        .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .oauth2ResourceServer(oauth2ResourceServer ->
            oauth2ResourceServer
                .jwt(jwtConfigurer ->
                    jwtConfigurer.jwtAuthenticationConverter(jwtAuthenticationConverter))
                // Spring registers a separate DPoP filter. Disable plain Bearer authentication.
                .authenticationConverter(request -> null)
                .authenticationEntryPoint(new DPoPAuthenticationEntryPoint())
                .dPoP(Customizer.withDefaults()))
        .build();
  }

  static void configureAuthorizeRequests(
      AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry
          authorizeRequests,
      OAuth2ClientResourceDetailProperties oAuth2ClientDetailProperties) {
    authorizeRequests
        .requestMatchers("/", "/error")
        .permitAll()
        .requestMatchers("/api/**")
        .hasAnyAuthority(
            oAuth2ClientDetailProperties.getDetail().stream()
                .map(Detail::getScope)
                .map(HelseIDJwtAuthenticationConverter.DEFAULT_AUTHORITY_PREFIX::concat)
                .toArray(String[]::new))
        .anyRequest()
        .authenticated();
  }
}
