package com.github.brane08.service.mvc;

import com.github.brane08.pagila.contries.CountriesService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@ActiveProfiles("test")
class SsoClient1ApplicationTests {

    @Autowired
    WebApplicationContext context;

    @Autowired
    CountriesService countriesService;

    MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void requestsWithoutBearerTokenAreRejected() throws Exception {
        mvc.perform(get("/api")).andExpect(status().isUnauthorized());
        mvc.perform(get("/")).andExpect(status().isUnauthorized());
    }

    @Test
    void healthIsOpenForTheContainerHealthcheck() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mvc.perform(get("/actuator/env")).andExpect(status().isUnauthorized());
    }

    @Test
    void apiReportsTheCallingUser() throws Exception {
        mvc.perform(get("/api").with(jwt().jwt(j -> j.subject("alice"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value(true))
                .andExpect(jsonPath("$.source").value("App1"))
                .andExpect(jsonPath("$.reqestedBy").value("alice"));
    }

    @Test
    void apiCountriesReturnsFirstPageSortedDescending() throws Exception {
        mvc.perform(post("/api/countries").with(jwt()).with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content.length()").value(10))
                .andExpect(jsonPath("$.content[0].country").value("Chile"));
    }

    @Test
    void indexPageRendersSearchForm() throws Exception {
        mvc.perform(get("/mvc/").contextPath("/mvc").with(jwt()))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("hx-post=\"/mvc/countries/search\"")))
                // the first page is loaded on open
                .andExpect(content().string(containsString("hx-get=\"/mvc/countries/search\" hx-trigger=\"load\"")));
        mvc.perform(get("/countries").with(jwt()))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Search countries")));
    }

    @Test
    void htmxSearchReturnsMatchingRowsAndPagination() throws Exception {
        mvc.perform(post("/countries/search").with(jwt()).with(csrf())
                        .header("HX-Request", "true")
                        .param("keyword", "ar")
                        .param("page", "1")
                        .param("size", "10"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Argentina")))
                .andExpect(content().string(containsString("Bulgaria")))
                .andExpect(content().string(not(containsString("Brazil"))))
                .andExpect(content().string(containsString("pagination")));
    }

    @Test
    void htmxSearchWithoutKeywordPagesThroughAll() throws Exception {
        mvc.perform(post("/countries/search").with(jwt()).with(csrf())
                        .header("HX-Request", "true")
                        .param("page", "3")
                        .param("size", "10"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Chad")))
                .andExpect(content().string(not(containsString("Afghanistan"))));
    }

    @Test
    void searchIsOnlyServedToHtmxRequests() throws Exception {
        mvc.perform(post("/countries/search").with(jwt()).with(csrf()).param("keyword", "ar"))
                .andExpect(status().is4xxClientError());
    }

    @Test
    void countriesServiceSearchIsCaseInsensitive() {
        var page = countriesService.findByCountryContainingIgnoreCase("AUSTR", PageRequest.of(0, 5, Sort.by("country")));

        assertThat(page.getContent()).extracting("country").containsExactly("Australia", "Austria");
        assertThat(page.getTotalElements()).isEqualTo(2);
    }

    @Test
    void pageZeroIsTreatedAsFirstPage() throws Exception {
        mvc.perform(post("/countries/search").with(jwt()).with(csrf())
                        .header("HX-Request", "true")
                        .param("page", "0")
                        .param("size", "10"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Afghanistan")));
    }

    @Test
    void paginationLinksAreHtmxGetsThatKeepTheKeyword() throws Exception {
        mvc.perform(get("/mvc/countries/search").contextPath("/mvc").with(jwt())
                        .header("HX-Request", "true")
                        .param("keyword", "a").param("page", "2").param("size", "5"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString(
                        "hx-get=\"/mvc/countries/search?page=3&amp;size=5&amp;keyword=a&amp;sort=country,asc\"")))
                .andExpect(content().string(containsString("hx-target=\"#countries-container\"")))
                .andExpect(content().string(containsString("<li class=\"page-item active\">")))
                .andExpect(content().string(containsString("2/")));
    }

    @Test
    void sortDirectionIsAppliedAndCarriedInLinks() throws Exception {
        mvc.perform(get("/countries/search").with(jwt())
                        .header("HX-Request", "true")
                        .param("sort", "country,desc").param("size", "5"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Chile")))
                .andExpect(content().string(not(containsString("Afghanistan"))))
                .andExpect(content().string(containsString("sort=country,desc")))
                // the header link toggles back to ascending
                .andExpect(content().string(containsString("page=1&amp;size=5&amp;keyword=&amp;sort=country,asc")));
    }

    @Test
    void blankKeywordAndOutOfRangeSizeAreNormalised() throws Exception {
        mvc.perform(get("/countries/search").with(jwt())
                        .header("HX-Request", "true")
                        .param("keyword", "  ").param("size", "1000"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Afghanistan")))
                .andExpect(content().string(containsString("Chile")))
                .andExpect(content().string(not(containsString("keyword=%20"))))
                .andExpect(content().string(containsString("size=100")));
        mvc.perform(get("/countries/search").with(jwt())
                        .header("HX-Request", "true")
                        .param("size", "0"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("1/22")));
    }

    @Test
    void noMatchesRendersEmptyTableWithoutPageLinks() throws Exception {
        mvc.perform(get("/countries/search").with(jwt())
                        .header("HX-Request", "true")
                        .param("keyword", "zzz"))
                .andExpect(status().isOk())
                .andExpect(content().string(not(containsString("page-link"))))
                .andExpect(content().string(containsString("0/0")));
    }

    @Test
    void sortOnOtherFieldsFallsBackToCountryAscending() throws Exception {
        mvc.perform(get("/countries/search").with(jwt())
                        .header("HX-Request", "true")
                        .param("sort", "lastUpdate,desc").param("size", "5"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Afghanistan")))
                .andExpect(content().string(containsString("sort=country,asc")));
    }
}
