package com.example.controller;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.example.model.HelseOidcUser;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.ui.ExtendedModelMap;
import org.thymeleaf.context.Context;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

class IndexControllerTest {

  private String render(HelseOidcUser user) {
    var model = new ExtendedModelMap();
    String view = new IndexController().index(model, user);
    var context = new Context();
    context.setVariables(model);
    var engine = new SpringTemplateEngine();
    engine.setTemplateResolver(new ClassLoaderTemplateResolver());
    return engine.process("templates/" + view + ".html", context);
  }

  private HelseOidcUser user(String issuer) {
    var token = OidcIdToken.withTokenValue("raw-token-value").issuer(issuer).subject("demo")
        .claim("name", "Demo <User>").claim(HelseOidcUser.SECURITY_LEVEL_CLAIM, "4").build();
    var info = OidcUserInfo.builder().subject("demo").claim(HelseOidcUser.PID_Claim, "00000000000").build();
    return new HelseOidcUser(Set.of(), token, info, "sub");
  }

  @Test
  void warnsBeforeSignIn() {
    String page = render(null);
    assertTrue(page.contains("Demo only"));
    assertTrue(page.contains("Sign in with HelseID"));
    assertFalse(page.contains("<pre"));
  }

  @Test
  void showsEscapedTestClaimsAfterWarningWithoutRawToken() {
    String page = render(user("https://helseid-sts.test.nhn.no"));
    assertTrue(page.contains("Demo only"));
    assertTrue(page.indexOf("Demo only") < page.indexOf("Demo &lt;User&gt;"));
    assertTrue(page.contains("[00000000000]"));
    assertTrue(page.contains("<strong>4</strong>"));
    assertTrue(page.contains(HelseOidcUser.PID_Claim));
    assertFalse(page.contains("raw-token-value"));
    assertFalse(page.contains("<User>"));
  }

  @Test
  void hidesClaimsForOtherIssuers() {
    String page = render(user("https://issuer.example"));
    assertTrue(page.contains("You are signed in."));
    assertFalse(page.contains("00000000000"));
    assertFalse(page.contains("<pre"));
    assertFalse(page.contains("Token info"));
  }
}
