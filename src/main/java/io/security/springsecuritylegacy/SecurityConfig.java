package io.security.springsecuritylegacy;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@EnableWebSecurity
@Configuration
public class SecurityConfig {

    /**
     *   DelegatingFilterProxy -> 'springSecurityFilterChain' 이름을 가진 Bean (FilterChainProxy) 에게 위임 -> SecurityFilterChain -> Filters -> Spring MVC
     *   모든 요청은 DelegatingFilterProxy, FilterChainProxy 를 수행한다.
     *   FilterChainProxy 는 내부에 SecurityFilterChain 가지고 있으며 1 : N 의 관계
     *   SecurityFilterChain 내부에 Filter 를 가지고 있으며 요청은 필터의 순서에 맞게 수행된다.
     *   Filter 를 모두 수행한 후 이상이 없는 경우 요청은 Spring MVC 를 진행한다.
     *
     *   DelegatingFilterProxy 는 서블릿 컨테이너와 애플리케이션 컨텍스트 간의 다리 역할
     *   HttpSecurity 의 최종 목적 SecurityFilterChain 생성
     *   WebSecurity  의 최종 목적 FilterChainProxy 생성
    * */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                        // 인증이 안된 사용자 Form 로그인 방식
                        .formLogin(Customizer.withDefaults());
        return http.build();
    }

    // 설정파일의 사용자 등록과 Bean 등록이 모두 있는 경우 Bean 설정이 우선
    @Bean
    public InMemoryUserDetailsManager inMemoryUserDetailsManager() {
        UserDetails user1 = User.withUsername("user1")
                .password("{noop}1111")
                .roles("USER")
                .build();

        UserDetails user2 = User.withUsername("user2")
                .password("{noop}1111")
                .roles("USER")
                .build();

        UserDetails user3 = User.withUsername("user3")
                .password("{noop}1111")
                .roles("USER")
                .build();

        return new InMemoryUserDetailsManager(user1, user2, user3);
    }
}
