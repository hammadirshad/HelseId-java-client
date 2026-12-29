package com.example.controller;

import com.example.model.HelseOidcUser;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class IndexController {

  @GetMapping("/")
  public String index(Model model, @AuthenticationPrincipal HelseOidcUser user) {
    model.addAttribute("signedIn", user != null);
    return "index";
  }
}
