from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('breach-check/', views.breach_check, name='breach_check'),
    path('security-tips/', views.security_tips, name='security_tips'),
    path('about/', views.about, name='about'),
    path('api/breach-range/<str:prefix>/', views.breach_range, name='breach_range'),
]
