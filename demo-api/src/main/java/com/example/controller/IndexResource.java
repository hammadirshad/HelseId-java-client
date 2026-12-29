package com.example.controller;

import java.util.Map;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class IndexResource {

  @RequestMapping("/")
  public Map<String, String> index() {
    return Map.of("message", "not-secured");
  }
}
