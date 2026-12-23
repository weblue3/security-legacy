package io.security.springsecuritylegacy;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import java.io.IOException;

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

    /**
     * 폼 인증 흐름
     * 클라이언트 요청 -> 권한 검사 필터(AuthorizationFilter) -> 접근 예외 발생(AccessDeniedException)
     * -> 예외 처리 필터(ExceptionTranslationFilter) -> 인증 시작(AuthenticationEntryPoint) -> 로그인 페이지
     * */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                        // 인증이 안된 사용자 Form 로그인 방식
                        .formLogin(form -> {
                            form
                                    //.loginPage("/loginPage")                                  // 사용자 정의 로그인 페이지로 전환, 기본 로그인페이지 무시
                                    .loginProcessingUrl("/loginProc")                           // 사용자 이름과 비밀번호를 검증할 URL 지정(Form action)
                                    .defaultSuccessUrl("/", true)      // 로그인 성공 이후 이동 페이지, alwaysUse가 true이면 무조건 지정된 위치로 이동(기본은 false)
                                                                                                // 인증전에 보안이 필요한 페이지를 방문하다가 인증에 성공한 경우이면 이전 위치로 리다이렉트 됨
                                    .failureUrl("/failed")                   //인증에 실패할 경우 사용자에게 보내질 URL을 지정,기본값은 /login?error 이다
                                    .usernameParameter("userId")
                                    .passwordParameter("passwd")
                                    // 핸들러를 지정하면 defaultSuccessUrl, failureUrl 보다 우선시 된다.
                                    .successHandler((request, response, authentication) -> {
                                        System.out.println("authentication : " + authentication);
                                        response.sendRedirect("/home");
                                    })
                                    .failureHandler((request, response, exception) -> {
                                        System.out.println("exception : " + exception.getMessage());
                                        response.sendRedirect("/login");
                                    })
                                    .permitAll();   // failureUrl(), loginPage(), loginProcessingUrl() 에 대한 URL 에 모든 사용자의 접근을 허용 함
                        });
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
