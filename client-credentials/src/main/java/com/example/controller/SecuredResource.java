package com.example.controller;

import java.util.Map;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SecuredResource {

  @RequestMapping("/api/secured")
  public Map<String, String> secured() {
    return Map.of("message", "secured");
  }
}
