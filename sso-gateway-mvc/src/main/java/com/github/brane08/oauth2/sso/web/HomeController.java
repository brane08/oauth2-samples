package com.github.brane08.oauth2.sso.web;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;

import java.time.LocalDate;

@Controller
public class HomeController {

    @ModelAttribute("year")
    public String yearAttribute() {
        return Integer.toString(LocalDate.now().getYear());
    }

    @GetMapping("/home")
    public String home(CsrfToken csrf, Model model) {
        // the logout form posts this token (and reading it makes Spring Security write the cookie)
        model.addAttribute("csrfParameter", csrf.getParameterName());
        model.addAttribute("csrfToken", csrf.getToken());
        return "home";
    }

    @GetMapping("/about")
    public String about() {
        return "about";
    }
}
