package com.example.controller;

import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SecureResource {

  @RequestMapping("/api/secured")
  public Map<String, String> secured() {
    return Map.of("message", "secured");
  }

  @RequestMapping("/api/client-name")
  public ResponseEntity<?> secureEndpoint(@AuthenticationPrincipal Jwt user) {
    String clientName = (String) user.getClaims().get("helseid://claims/client/client_name");
    String parentOrgNumber = (String) user.getClaims().get("helseid://claims/client/claims/orgnr_parent");
    return new ResponseEntity<>(clientName + "[" + parentOrgNumber + "]", HttpStatus.OK);
  }
}
