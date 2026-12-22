package com.github.brane08.oauth2.sso.web;

import org.springframework.security.web.server.csrf.CsrfToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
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
    public Mono<String> home(ServerWebExchange exchange, Model model) {
        // the logout form posts this token (subscribing to it makes Spring Security write the cookie)
        Mono<CsrfToken> csrf = exchange.getAttribute(CsrfToken.class.getName());
        if (csrf == null) {
            return Mono.just("home");
        }
        return csrf.doOnNext(token -> {
            model.addAttribute("csrfParameter", token.getParameterName());
            model.addAttribute("csrfToken", token.getToken());
        }).thenReturn("home");
    }

    @GetMapping("/about")
    public String about() {
        return "about";
    }
}
