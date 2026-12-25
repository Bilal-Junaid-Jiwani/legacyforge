<?php
// Laravel-style routes (inert fixture).
Route::get('/shop/products', 'ProductController@index');
Route::post('/shop/orders', 'OrderController@store');
Route::delete('/shop/orders/{id}', 'OrderController@destroy');
