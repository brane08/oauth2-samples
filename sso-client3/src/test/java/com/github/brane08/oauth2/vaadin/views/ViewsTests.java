package com.github.brane08.oauth2.vaadin.views;

import com.vaadin.flow.component.Component;
import com.vaadin.flow.component.button.Button;
import com.vaadin.flow.component.html.H2;
import com.vaadin.flow.component.html.Span;
import com.vaadin.flow.component.tabs.Tab;
import com.vaadin.flow.component.textfield.TextField;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** Builds the views' component trees directly (no browser / UI round-trip needed). */
class ViewsTests {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    private static Stream<Component> all(Component root) {
        return Stream.concat(Stream.of(root), root.getChildren().flatMap(ViewsTests::all));
    }

    private static List<String> texts(Component root, Class<? extends Component> type) {
        return all(root).filter(type::isInstance).map(c -> c.getElement().getText()).toList();
    }

    @Test
    void indexViewHasMenuAndWelcome() {
        IndexView view = new IndexView();

        assertThat(all(view).filter(Tab.class::isInstance).map(c -> ((Tab) c).getLabel()))
                .containsExactly("Dashboard", "Users", "Settings", "Logout");
        assertThat(texts(view.getContent(), H2.class)).containsExactly("Welcome to the landing page!");
    }

    @Test
    void helloWorldViewHasNameFieldAndButton() {
        HelloWorldView view = new HelloWorldView();

        assertThat(view.getId()).hasValue("hello-world-view");
        assertThat(all(view).filter(TextField.class::isInstance).map(c -> ((TextField) c).getLabel())).containsExactly("Your name");
        assertThat(all(view).filter(Button.class::isInstance).map(c -> ((Button) c).getText())).containsExactly("Say hello");
    }

    @Test
    void debugViewShowsJwtDetails() {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").subject("alice").claim("scope", List.of("openid"))
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));

        List<String> spans = texts(new DebugView(), Span.class);

        assertThat(spans).contains("Name: alice", "JWT Scope: [openid]");
        assertThat(spans).anyMatch(s -> s.startsWith("JWT Claims: "));
    }

    @Test
    void debugViewWithoutJwtSkipsClaims() {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("bob", null, "ROLE_USER"));

        List<String> spans = texts(new DebugView(), Span.class);

        assertThat(spans).contains("Name: bob").noneMatch(s -> s.startsWith("JWT Claims"));
    }
}
