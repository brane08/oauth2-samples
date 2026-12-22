package com.github.brane08.service.mvc.rest;

import com.github.brane08.pagila.contries.CountriesService;
import com.github.brane08.pagila.contries.Country;
import com.github.brane08.pagila.contries.CountryFilter;
import io.github.wimdeblauwe.htmx.spring.boot.mvc.HxRequest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.view.FragmentsRendering;

@Controller
public class MvcController {

    private final CountriesService service;

    public MvcController(CountriesService service) {
        this.service = service;
    }

    @GetMapping("/")
    public String index(Model model) {
        model.addAttribute("filter", new CountryFilter());
        return "index";
    }

    static final int MAX_PAGE_SIZE = 100;

    /**
     * Search form posts here; pagination and sort links GET here carrying keyword/page/size/sort,
     * so paging keeps the current filter.
     */
    @HxRequest
    @RequestMapping(value = "/countries/search", method = {RequestMethod.GET, RequestMethod.POST})
    public FragmentsRendering searchCountries(@ModelAttribute CountryFilter filter,
                                              @PageableDefault(size = 10, sort = "country") Pageable pageable,
                                              Model model) {
        filter.setSize(Math.clamp(filter.getSize(), 1, MAX_PAGE_SIZE));
        filter.setPage(Math.max(filter.getPage(), 1));
        if (filter.getKeyword() != null && filter.getKeyword().isBlank()) {
            filter.setKeyword(null);
        }
        Sort.Order countryOrder = pageable.getSort().getOrderFor("country");
        Sort.Direction direction = countryOrder != null ? countryOrder.getDirection() : Sort.Direction.ASC;
        Pageable appliedPageable = PageRequest.of(filter.getPage() - 1, filter.getSize(), Sort.by(direction, "country"));

        Page<Country> countries = filter.getKeyword() != null
                ? service.findByCountryContainingIgnoreCase(filter.getKeyword(), appliedPageable)
                : service.findAllCountries(appliedPageable);

        model.addAttribute("countries", countries);
        model.addAttribute("filter", filter);
        model.addAttribute("sortDir", direction.isAscending() ? "asc" : "desc");

        return FragmentsRendering
                // view-name fragment parameters must be named
                .fragment("fragments/countries :: table(countries=${countries}, filter=${filter}, sortDir=${sortDir})")
                .fragment("fragments/countries :: pagination(countries=${countries}, filter=${filter}, sortDir=${sortDir})")
                .build();
    }

    @GetMapping("/countries")  // Initial page load
    public String countriesPage(Model model) {
        model.addAttribute("filter", new CountryFilter());
        return "index";  // Full page (the countries search page)
    }
}
