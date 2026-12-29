package com.example.controller;

import com.example.model.HelseOidcUser;
import org.json.JSONObject;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class IndexController {

  private static final String TEST_ISSUER = "https://helseid-sts.test.nhn.no";

  @GetMapping("/")
  public String index(Model model, @AuthenticationPrincipal HelseOidcUser user) {
    model.addAttribute("signedIn", user != null);
    if (user != null && TEST_ISSUER.equals(user.getIdToken().getClaimAsString("iss"))) {
      model.addAttribute("fullName", user.getFullName());
      model.addAttribute("pid", user.getPid());
      model.addAttribute("securityLevel", user.getSecurityLevel());
      model.addAttribute("claims", new JSONObject(user.getClaims()).toString(2));
    }
    return "index";
  }
}
