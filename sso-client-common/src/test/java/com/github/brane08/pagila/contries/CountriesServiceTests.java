package com.github.brane08.pagila.contries;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class CountriesServiceTests {

    @Autowired
    CountriesRepository repository;

    @Test
    void pagesThroughAllCountries() {
        CountriesService service = new CountriesService(repository);

        Page<Country> page = service.findAllCountries(PageRequest.of(2, 10, Sort.by("country")));

        assertThat(page.getTotalElements()).isEqualTo(22);
        assertThat(page.getContent()).extracting(Country::getCountry).containsExactly("Chad", "Chile");
        Country chad = page.getContent().getFirst();
        assertThat(chad.getCountryId()).isEqualTo(21);
        assertThat(chad.getLastUpdate()).isNotNull();
    }

    @Test
    void searchIsCaseInsensitiveAndPaged() {
        CountriesService service = new CountriesService(repository);

        Page<Country> page = service.findByCountryContainingIgnoreCase("AR", PageRequest.of(0, 2, Sort.by("country")));

        assertThat(page.getTotalElements()).isEqualTo(4); // Argentina, Armenia, Belarus, Bulgaria
        assertThat(page.getContent()).extracting(Country::getCountry).containsExactly("Argentina", "Armenia");
    }

    @Test
    void entityAndFilterAccessors() {
        Country country = new Country();
        Instant now = Instant.now();
        country.setCountryId(7);
        country.setCountry("Testland");
        country.setLastUpdate(now);
        assertThat(country).extracting(Country::getCountryId, Country::getCountry, Country::getLastUpdate)
                .containsExactly(7, "Testland", now);

        CountryFilter filter = new CountryFilter();
        assertThat(filter).extracting(CountryFilter::getKeyword, CountryFilter::getPage, CountryFilter::getSize)
                .containsExactly(null, 1, 10);
        filter.setKeyword("x");
        filter.setPage(3);
        filter.setSize(25);
        assertThat(filter).extracting(CountryFilter::getKeyword, CountryFilter::getPage, CountryFilter::getSize)
                .containsExactly("x", 3, 25);
    }
}
