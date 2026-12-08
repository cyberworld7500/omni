// OMNI Pentest v8 Website - Main Bootstrap

document.addEventListener('DOMContentLoaded', () => {
  initNavbar();
  initScrollEffects();
  initButtons();
  initSmoothScroll();
});

// Navbar interactivity
function initNavbar() {
  const navbar = document.getElementById('navbar');
  const menuToggle = document.getElementById('menu-toggle');
  const navLinks = document.querySelector('.nav-links');

  if (menuToggle) {
    menuToggle.addEventListener('click', () => {
      navLinks.style.display = navLinks.style.display === 'flex' ? 'none' : 'flex';
    });
  }

  // Navbar background on scroll
  window.addEventListener('scroll', () => {
    if (window.scrollY > 50) {
      navbar.style.boxShadow = '0 8px 32px rgba(0, 217, 255, 0.2)';
    } else {
      navbar.style.boxShadow = '0 4px 12px rgba(0, 0, 0, 0.3)';
    }
  });
}

// Scroll effects
function initScrollEffects() {
  const observerOptions = {
    threshold: 0.1,
    rootMargin: '0px 0px -100px 0px'
  };

  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.style.opacity = '1';
        entry.target.style.transform = 'translateY(0)';
      }
    });
  }, observerOptions);

  document.querySelectorAll('.feature-card, .pricing-card, .download-card, .requirement-card').forEach(el => {
    el.style.opacity = '0';
    el.style.transform = 'translateY(20px)';
    el.style.transition = 'all 0.6s ease-out';
    observer.observe(el);
  });
}

// Button interactions
function initButtons() {
  const buttons = document.querySelectorAll('.btn');
  buttons.forEach(btn => {
    btn.addEventListener('mouseenter', () => {
      btn.style.transform = 'scale(1.05)';
    });
    btn.addEventListener('mouseleave', () => {
      btn.style.transform = 'scale(1)';
    });
  });
}

// Smooth scroll for anchor links
function initSmoothScroll() {
  document.querySelectorAll('a[href^="#"]').forEach(anchor => {
    anchor.addEventListener('click', (e) => {
      e.preventDefault();
      const target = document.querySelector(anchor.getAttribute('href'));
      if (target) {
        target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  });
}

// Console greeting
console.log('%c╔════════════════════════════════════════════════════╗', 'color: #00d9ff; font-weight: bold;');
console.log('%c║  OMNI Pentest v8 — Paranoid Tech                 ║', 'color: #39ff14; font-weight: bold;');
console.log('%c║  github.com/cyberworld7500/omni                  ║', 'color: #00d9ff; font-weight: bold;');
console.log('%c╚════════════════════════════════════════════════════╝', 'color: #00d9ff; font-weight: bold;');
